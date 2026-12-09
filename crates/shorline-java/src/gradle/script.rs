//! What a Gradle build script declares: coordinates written in a string or
//! as a map, and the plain assignments their versions may refer to.
//!
//! The reader follows statements, calls and maps far enough to know three
//! things: which call a literal is an argument of, which `group`, `name`
//! and `version` keys belong together, and which names a statement gives a
//! string. It runs in one pass and holds only the current statement's
//! first few tokens, so its memory stays in step with what it reports.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use shorline_core::LineNumber;

use super::catalog::normalized;
use super::lexer::{Dialect, Lexer, Literal, Part, Token};

/// How many brackets deep the reader follows. Deeper, brackets are
/// counted but not told apart: what they hold counts as part of the
/// deepest one followed.
const MAX_FRAMES: usize = 256;

/// The most tokens of one statement kept to tell whether it is an
/// assignment. Longer statements are not plain assignments.
const MAX_STATEMENT_TOKENS: usize = 32;

/// The longest name taken for a configuration, in bytes. One call may
/// declare many libraries, and each keeps the name.
const MAX_SCOPE_LEN: usize = 256;

/// Calls whose strings name no library the build uses. `exclude` is given
/// what a dependency or an archive leaves out, and the `dependencySet` of
/// Spring's dependency management plugin a group and a version. The others
/// are given a capability, which is what libraries that stand in for each
/// other share, or, as `select('a:b:0')` is, which of those to take.
const NOT_DECLARING: &[&str] = &[
    "capability",
    "dependencySet",
    "exclude",
    "requireCapabilities",
    "requireCapability",
    "select",
    "withCapability",
];

/// Words that never name a configuration: a statement starting with one is
/// not a dependency call.
const KEYWORDS: &[&str] = &[
    "abstract",
    "as",
    "assert",
    "break",
    "by",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "def",
    "do",
    "else",
    "false",
    "final",
    "finally",
    "for",
    "fun",
    "if",
    "import",
    "in",
    "interface",
    "internal",
    "is",
    "new",
    "null",
    "object",
    "override",
    "package",
    "private",
    "protected",
    "public",
    "return",
    "static",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typealias",
    "val",
    "var",
    "when",
    "while",
];

/// Words that may come before the name an assignment sets.
const MODIFIERS: &[&str] = &[
    "def", "val", "var", "const", "final", "private", "internal", "public", "static", "void",
    "String",
];

/// Words that start a statement whose `(…)` holds a condition or a range,
/// and whose body may follow with no braces.
const CONTROLS: &[&str] = &["if", "while", "for"];

/// Names whose blocks configure other projects, wherever they stand.
const OTHER_PROJECTS: &[&str] = &["allprojects", "subprojects"];

/// Calls that configure other projects where they start a statement, as
/// `project(':app') { … }` does. Elsewhere `project(…)` is a value.
const CONFIGURING_CALLS: &[&str] = &["configure", "project"];

/// The blocks outside any other that are the script's own in a script that
/// configures other projects. Any other block there, such as a function's
/// body or a closure kept for later, may run for another project.
const OWN_BLOCKS: &[&str] = &[
    BUILDSCRIPT,
    "configurations",
    "dependencies",
    "dependencyResolutionManagement",
    "ext",
    "extra",
];

/// The block that Gradle runs before the rest of its script.
const BUILDSCRIPT: &str = "buildscript";

/// What comes before a name that [may come
/// later](Reader::may_come_later), until the file has ended.
const LATER: &str = "later:";

/// Words that declare a class or the like, before its name.
const CLASSES: &[&str] = &["class", "enum", "interface", "object", "trait"];

/// Words that start a label of a Groovy `switch`.
const LABELS: &[&str] = &["case", "default"];

/// What one script declares.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Script {
    /// What the script gives its local names, each under its [`local_key`],
    /// and the versions of a catalog, each under its [`catalog_key`].
    pub(super) locals: HashMap<String, Assigned>,
    /// What the script gives all other names, in statements such as
    /// `x = '1.0'` and `ext.x = '1.0'`, wherever they stand and whatever
    /// the name is set on. A name given two different things is unknown.
    pub(super) shared: HashMap<String, Assigned>,
    /// The script configures other projects, in `subprojects { … }` or the
    /// like.
    configures: bool,
    /// Coordinates, in file order.
    pub(super) declarations: Vec<Declaration>,
}

impl Script {
    /// The versions of a catalog, each under its [`catalog_key`].
    pub(super) fn catalog_versions(&self) -> impl Iterator<Item = (&String, &Assigned)> {
        self.locals.iter().filter(|(key, _)| {
            key.split_once(':')
                .is_some_and(|(kind, _)| kind == CATALOG_VERSION)
        })
    }
}

/// What an assignment gives a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Assigned {
    /// A string literal with no reference in it.
    Value(String),
    /// Anything else: the name's value is not known.
    Unknown,
}

impl Assigned {
    pub(super) fn value(&self) -> Option<&str> {
        match self {
            Self::Value(value) => Some(value),
            Self::Unknown => None,
        }
    }
}

/// The projects that a part of a script runs for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Projects {
    /// The script's own.
    #[default]
    Own,
    /// Others, as in `subprojects { … }`, or the reader cannot tell.
    Others,
}

/// Coordinates a script writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Declaration {
    pub(super) form: Form,
    /// The projects they are for.
    pub(super) projects: Projects,
    /// The configuration the coordinates are declared in, such as
    /// `implementation`, or the call they are otherwise given to: see
    /// [`scope_of`].
    pub(super) scope: Option<String>,
    pub(super) line: Option<LineNumber>,
    /// The coordinates as written.
    pub(super) symbol: String,
    /// The version may be another than the one written: their block holds a
    /// `version { … }`, as in `implementation('a:b:1') { version { strictly
    /// '2' } }`, or a call [changes the text](changes_text).
    pub(super) version_changes: bool,
}

/// How coordinates are written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Form {
    /// One string: `group:artifact`, then optionally `:version`,
    /// `:classifier` and `@extension`.
    Notation(Vec<Part>),
    /// `group: …, name: …, version: …`, or with `=`, as in Kotlin's named
    /// arguments, or in that order with no names, as in Kotlin's
    /// `implementation("group", "name", "version")`.
    Map {
        group: Vec<Part>,
        name: Vec<Part>,
        version: Option<Vec<Part>>,
    },
}

impl Form {
    /// The parts of the coordinates, to change.
    fn parts_mut(&mut self) -> impl Iterator<Item = &mut Part> {
        let (first, second, third) = match self {
            Self::Notation(parts) => (parts.as_mut_slice(), [].as_mut_slice(), None),
            Self::Map {
                group,
                name,
                version,
            } => (
                group.as_mut_slice(),
                name.as_mut_slice(),
                version.as_deref_mut(),
            ),
        };
        let parts = first.iter_mut().chain(second);
        parts.chain(third.unwrap_or_default())
    }
}

/// Reads one script. Coordinates whose group is written out and is not
/// `wanted` are dropped.
pub(super) fn read(text: &str, dialect: Dialect, wanted: impl Fn(&str) -> bool) -> Script {
    let mut reader = Reader {
        frames: vec![Frame::new(0)],
        overflow: 0,
        line_ended: false,
        last: Last::Other,
        about_next: Projects::Own,
        loop_next: None,
        annotation: Annotation::None,
        join: Join::None,
        dialect,
        script: Script::default(),
        locals: Vec::new(),
        in_sight: HashMap::new(),
        next_local: LocalNumber(0),
        owners: Vec::new(),
        next_statement: StatementNumber(0),
        with_version_block: HashSet::new(),
        imports_all: false,
        names: Vec::new(),
        after: After::Other,
        wanted,
    };
    for (token, line) in Lexer::new(text, dialect) {
        reader.token(token, LineNumber::new(line));
    }
    reader.close_from(1);
    reader.end_statement();
    let mut declarations = std::mem::take(&mut reader.script.declarations);
    for declaration in &mut declarations {
        reader.settle_later(declaration.form.parts_mut());
    }
    for (declaration, owner) in declarations.iter_mut().zip(&reader.owners) {
        declaration.version_changes |= owner
            .as_ref()
            .is_some_and(|owner| reader.with_version_block.contains(owner));
    }
    reader.script.declarations = declarations;
    if !reader.script.configures {
        for declaration in &mut reader.script.declarations {
            declaration.projects = Projects::Own;
        }
    }
    reader.script
}

struct Reader<W> {
    /// The file, then each bracket open around the reader.
    frames: Vec<Frame>,
    /// Brackets open past [`MAX_FRAMES`].
    overflow: usize,
    /// A line ended in a statement since the last token.
    line_ended: bool,
    last: Last,
    /// The projects that the statement whose body comes next is about, as
    /// `for (p in subprojects)` is about others.
    about_next: Projects,
    /// The [`Statement::locals`] of the statement whose body comes next.
    loop_next: Option<usize>,
    annotation: Annotation,
    join: Join,
    dialect: Dialect,
    script: Script,
    /// The local names declared so far in the file and in each block open
    /// around the reader, those of the innermost last.
    locals: Vec<String>,
    /// The same names, each with the [number](LocalNumber) of each of its
    /// declarations, the innermost last. One with none, as `val name by
    /// project` is, makes the name stand for that of the build.
    in_sight: HashMap<String, Vec<Option<LocalNumber>>>,
    /// The number of the next local name the script declares.
    next_local: LocalNumber,
    /// The statement that each of [`Script::declarations`] is in, the
    /// innermost one.
    owners: Vec<Option<StatementNumber>>,
    next_statement: StatementNumber,
    /// The statements with a `version { … }` somewhere in their blocks.
    with_version_block: HashSet<StatementNumber>,
    /// The script has an `import static` of all that a class holds, which
    /// may be any name. One [of the platform](is_platform) does not count.
    imports_all: bool,
    /// The names that a Groovy lambda takes, if a `->` comes next.
    names: Vec<String>,
    after: After,
    wanted: W,
}

/// Which of a script's declarations of a local name one is, counted from 0
/// in the order they are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LocalNumber(usize);

impl LocalNumber {
    fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// Which of a script's statements one is, counted from 0 in the order they
/// start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct StatementNumber(usize);

impl StatementNumber {
    fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

/// What the last token of a Groovy script was, for [`Reader::track`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    Other,
    Dot,
    /// A name by itself.
    Name,
    /// A name after a `.`.
    Member,
}

/// What the last token was, where it changes how the next is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Last {
    Other,
    /// One of [`NOT_DECLARING`], on the current line.
    NotDeclaring,
    /// Kotlin's `when`, or the end of the `(…)` after it: a `{` that
    /// follows holds branches.
    When,
    /// The name `create`, of the call that makes a dependency.
    Create,
    /// The name `module`, of a call that makes one where dependencies are
    /// declared.
    Module,
    /// The name `dependencies`: a `{` that follows declares dependencies.
    Dependencies,
    /// The name `constraints` or `forEach`: a `{` that follows declares
    /// dependencies if the block around it does.
    Inner,
    /// The name `catch`, or Kotlin's `fun`: a `(` that follows opens a list
    /// of parameters.
    Takes,
    /// The name `version`: a `{` that follows may change the version of the
    /// library whose block it is in.
    Version,
}

impl Last {
    fn of(word: &str, dialect: Dialect) -> Self {
        match word {
            word if NOT_DECLARING.contains(&word) => Self::NotDeclaring,
            "when" if dialect == Dialect::Kotlin => Self::When,
            "create" => Self::Create,
            "module" => Self::Module,
            "dependencies" => Self::Dependencies,
            "constraints" | "forEach" => Self::Inner,
            "catch" | "fun" => Self::Takes,
            "version" => Self::Version,
            _ => Self::Other,
        }
    }
}

/// Whether a block sees a local name declared outside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    Yes,
    Maybe,
}

/// How far a string joined to coordinates with `+` is read. The index is
/// that of the coordinates in [`Script::declarations`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Join {
    None,
    /// The last token is the end of the coordinates as read so far.
    Coordinates(usize),
    /// A `+` came after them.
    Plus(usize),
    /// A `.` came after them.
    Dot(usize),
}

/// How far an annotation before a statement is read: `@`, a name, which
/// may be a path or have a target as `@file:Suppress` does, then arguments
/// in parentheses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Annotation {
    None,
    At,
    Name,
    /// Inside the arguments, this many parentheses deep.
    Arguments(usize),
}

/// The file, or one open bracket.
struct Frame {
    /// `{`, `(` or `[`; 0 for the file.
    open: u8,
    /// The statement being read, in the file and in braces.
    statement: Statement,
    /// The `group`, `name` and `version` arguments met in this frame, or
    /// for braces in this statement.
    map: MapArgs,
    /// The names this frame gives a function's parameters, if it is a
    /// parameter list.
    binds: Option<Binds>,
    /// What came right before the bracket.
    after: Last,
    /// The frame is a block that declares dependencies: that of
    /// `dependencies`, or of an `if`, a loop or the like inside it.
    dependencies: bool,
    /// The projects its statements may run for, in the file and in braces.
    projects: Projects,
    /// How many of [`Reader::locals`] the blocks around it declare.
    locals: usize,
    /// The first local name sure to be seen in it.
    sees_from: LocalNumber,
    /// It is in the body of a class.
    in_class: bool,
}

impl Frame {
    fn new(open: u8) -> Self {
        Self {
            open,
            statement: Statement::default(),
            map: MapArgs::starting(),
            binds: None,
            after: Last::Other,
            dependencies: false,
            projects: Projects::Own,
            locals: 0,
            sees_from: LocalNumber(0),
            in_class: false,
        }
    }

    fn holds_statements(&self) -> bool {
        matches!(self.open, 0 | b'{')
    }

    /// Whether the frame is the `(…)` after Kotlin's `when`.
    fn is_subject(&self) -> bool {
        self.open == b'(' && self.after == Last::When
    }

    /// Whether the frame holds the branches of Kotlin's `when`.
    fn holds_branches(&self) -> bool {
        self.open == b'{' && self.after == Last::When
    }
}

#[derive(Default)]
struct Statement {
    /// Its number, once it has a token.
    number: Option<StatementNumber>,
    /// The line it starts on.
    line: Option<LineNumber>,
    /// Tokens so far, at any depth.
    count: usize,
    /// The first [`MAX_STATEMENT_TOKENS`] of them.
    tokens: Vec<Token>,
    head: Head,
    /// The last token leaves the statement open across a line end, as a
    /// trailing comma or operator does.
    open_ended: bool,
    /// The statement starts with `def`, `val` or the like: it declares the
    /// names it sets.
    declares: bool,
    /// The names a declaration sets after its first, as `b` is in
    /// `def a = '1', b = '2'`.
    also_set: Vec<String>,
    listing: Listing,
    header: Header,
    /// The projects that the statement whose body this is is about.
    about: Projects,
    /// How many of [`Reader::locals`] were declared before it, once it has a
    /// token. Those after them are the names that it takes itself: as the
    /// function it declares, or from the loop whose body it is.
    locals: Option<usize>,
    /// It declares a function.
    function: bool,
}

impl Statement {
    /// Whether it starts with a call that is [`NOT_DECLARING`].
    fn is_not_declaring(&self) -> bool {
        self.head
            .call()
            .is_some_and(|call| NOT_DECLARING.contains(&call))
    }
}

/// The `(…)` a statement that starts with one of [`CONTROLS`] has before
/// its body.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Header {
    #[default]
    None,
    Open,
    /// The `(…)` has just closed: the body comes next.
    Closed,
}

/// Which words in a parameter list are the parameters' names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parameters {
    /// Kotlin's `fun f(name: Type)`: the name before each `:`.
    BeforeColon,
    /// Groovy's `def f(name)` and `def f(Type name)`: the last name of
    /// each.
    Last,
    /// Groovy's `int f(Type name)`, which may be a call instead, as
    /// `implementation platform(bom)` is: the second of just two names.
    SecondOfTwo,
}

/// The names a parameter list gives a function's parameters.
struct Binds {
    parameters: Parameters,
    names: Vec<String>,
    /// The last token of the parameter being read, if it is a name.
    last: Option<String>,
    /// How many tokens the parameter being read has, while all are names.
    all_names: Option<usize>,
    /// What is left of the parameter being read is its type or its
    /// default value.
    named: bool,
}

impl Binds {
    fn new(parameters: Parameters) -> Self {
        Self {
            parameters,
            names: Vec::new(),
            last: None,
            all_names: Some(0),
            named: false,
        }
    }

    /// Reads one token of the list, outside any bracket inside it.
    fn token(&mut self, token: &Token) {
        let kotlin = self.parameters == Parameters::BeforeColon;
        match token {
            Token::Sym(b',') => self.end_parameter(),
            _ if self.named => {}
            Token::Sym(b':') if kotlin => self.name(),
            Token::Sym(b'=') if !kotlin => self.name(),
            Token::Ident(word) => {
                self.last = Some(word.clone());
                self.all_names = self.all_names.map(|count| count.saturating_add(1));
            }
            _ => {
                self.last = None;
                self.all_names = None;
            }
        }
    }

    /// Takes the name of the parameter being read from what came so far.
    fn name(&mut self) {
        self.named = true;
        let fits = self.parameters != Parameters::SecondOfTwo || self.all_names == Some(2);
        if let Some(name) = self.last.take()
            && fits
            && !KEYWORDS.contains(&name.as_str())
        {
            self.names.push(name);
        }
    }

    fn end_parameter(&mut self) {
        if !self.named && self.parameters != Parameters::BeforeColon {
            self.name();
        }
        self.last = None;
        self.all_names = Some(0);
        self.named = false;
    }

    fn finish(mut self) -> Vec<String> {
        self.end_parameter();
        self.names
    }
}

/// How far a declaration's next name is read: a comma outside any bracket,
/// a name, then `=`.
#[derive(Default)]
enum Listing {
    #[default]
    Elsewhere,
    AfterComma,
    Name(String),
}

/// The call a statement starts with.
#[derive(Default)]
enum Head {
    #[default]
    None,
    /// A name, which is a call if what follows is an argument.
    Pending(String),
    Call(String),
}

impl Head {
    fn call(&self) -> Option<&str> {
        match self {
            Self::Call(name) => Some(name),
            Self::None | Self::Pending(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    Group,
    Name,
    Version,
}

/// A key, its separator and its value, as far as they are read.
enum KeyState {
    Idle,
    Key(Key, Option<LineNumber>),
    Separated(Key, Option<LineNumber>),
    /// A value, kept until what follows shows it is the whole argument.
    Value(Key, Vec<Part>, String, Option<LineNumber>),
}

/// A value's parts, and the value as written.
type Written = (Vec<Part>, String);

/// The coordinates a frame's arguments spell, the same as written, and the
/// line they are on.
type FoundMap = (Form, String, Option<LineNumber>);

struct MapArgs {
    /// The next token starts an argument.
    at_argument: bool,
    state: KeyState,
    group: Option<Written>,
    name: Option<Written>,
    version: Option<Written>,
    /// The line of the first key read.
    line: Option<LineNumber>,
    /// The arguments written with no key, where they may be a group, a
    /// name and a version: in a Kotlin call that declares a dependency.
    unkeyed: Option<Unkeyed>,
}

/// One argument written with no key.
enum Argument {
    /// One string.
    Literal(Literal),
    /// One name.
    Name(String),
    Other,
}

/// How many arguments a group, a name and a version take.
const COORDINATE_ARGUMENTS: usize = 3;

/// A call's first arguments, the [`COORDINATE_ARGUMENTS`] that may be a
/// group, a name and a version.
#[derive(Default)]
struct Unkeyed {
    ended: Vec<Argument>,
    /// The argument being read, once it has a token.
    current: Option<Argument>,
    /// The line of the first argument.
    line: Option<LineNumber>,
}

impl Unkeyed {
    fn token(&mut self, token: &Token, line: Option<LineNumber>) {
        if *token == Token::Sym(b',') {
            self.end_argument();
            return;
        }
        if self.ended.len() >= COORDINATE_ARGUMENTS {
            return;
        }
        if self.line.is_none() {
            self.line = line;
        }
        self.current = Some(match (&self.current, token) {
            (None, Token::Str(literal)) => Argument::Literal(literal.clone()),
            (None, Token::Ident(name)) => Argument::Name(name.clone()),
            _ => Argument::Other,
        });
    }

    fn end_argument(&mut self) {
        if let Some(argument) = self.current.take()
            && self.ended.len() < COORDINATE_ARGUMENTS
        {
            self.ended.push(argument);
        }
    }

    /// The group the first argument spells, one string with no colon and
    /// no reference, and the line it is on. With it, the name and the
    /// version, when the second argument is one string with no colon: the
    /// version is then the third, a string, a name, or anything else,
    /// which is a version not known.
    fn finish(mut self) -> Option<ByPlace> {
        self.end_argument();
        let mut ended = self.ended.into_iter();
        let Some(Argument::Literal(group)) = ended.next() else {
            return None;
        };
        let written_out = matches!(group.parts.as_slice(), [Part::Text(_)]);
        if !written_out || group.has_colon() {
            return None;
        }
        let rest = match ended.next() {
            Some(Argument::Literal(name)) if name.has_colon() => return None,
            Some(Argument::Literal(name)) => {
                let version = ended.next().map(|argument| match argument {
                    Argument::Literal(literal) => (literal.parts, literal.raw),
                    Argument::Name(name) => {
                        let raw = format!("${name}");
                        (vec![Part::Var(name)], raw)
                    }
                    Argument::Other => (vec![Part::Expr], String::new()),
                });
                Some(((name.parts, name.raw), version))
            }
            _ => None,
        };
        Some(ByPlace {
            group: (group.parts, group.raw),
            rest,
            line: self.line,
        })
    }
}

/// What a call's arguments with no key spell.
struct ByPlace {
    group: Written,
    /// The name, and the version if one follows it.
    rest: Option<(Written, Option<Written>)>,
    line: Option<LineNumber>,
}

impl MapArgs {
    fn starting() -> Self {
        Self {
            at_argument: true,
            state: KeyState::Idle,
            group: None,
            name: None,
            version: None,
            line: None,
            unkeyed: None,
        }
    }

    /// Reads one token of this frame. `:`, `=` or `to` separates a key from
    /// its value, `=` as in Kotlin's named arguments. Where `=` assigns
    /// instead, as in `group = 'org.harborline'`, a statement holds one
    /// key, which names nothing on its own.
    fn token(&mut self, token: &Token, line: Option<LineNumber>) {
        if let Some(unkeyed) = &mut self.unkeyed {
            unkeyed.token(token, line);
        }
        let at_argument = std::mem::replace(&mut self.at_argument, false);
        let state = std::mem::replace(&mut self.state, KeyState::Idle);
        self.state = match (state, token) {
            (KeyState::Value(key, parts, raw, at), Token::Sym(b',')) => {
                self.keep(key, parts, raw, at);
                self.at_argument = true;
                KeyState::Idle
            }
            (KeyState::Value(key, ..), _) => {
                // More follows the value, such as `+ suffix`: it is not
                // known, and a group or name not known names nothing.
                if key == Key::Version {
                    self.keep(key, vec![Part::Expr], String::new(), None);
                }
                KeyState::Idle
            }
            (_, Token::Sym(b',')) => {
                self.at_argument = true;
                KeyState::Idle
            }
            (_, Token::Ident(word)) if at_argument => match key_of(word) {
                Some(key) => KeyState::Key(key, line),
                None => KeyState::Idle,
            },
            // `'group': …`, or `"group" to …` in Kotlin's `mapOf`.
            (_, Token::Str(literal)) if at_argument => match literal.parts.as_slice() {
                [Part::Text(word)] => {
                    key_of(word).map_or(KeyState::Idle, |key| KeyState::Key(key, line))
                }
                _ => KeyState::Idle,
            },
            (KeyState::Key(key, at), Token::Sym(b':' | b'=')) => KeyState::Separated(key, at),
            (KeyState::Key(key, at), Token::Ident(word)) if word == "to" => {
                KeyState::Separated(key, at)
            }
            (KeyState::Separated(key, at), Token::Str(literal)) => {
                KeyState::Value(key, literal.parts.clone(), literal.raw.clone(), at)
            }
            (KeyState::Separated(Key::Version, at), Token::Ident(name)) => KeyState::Value(
                Key::Version,
                vec![Part::Var(name.clone())],
                format!("${name}"),
                at,
            ),
            _ => KeyState::Idle,
        };
    }

    fn keep(&mut self, key: Key, parts: Vec<Part>, raw: String, line: Option<LineNumber>) {
        if self.line.is_none() {
            self.line = line;
        }
        let slot = match key {
            Key::Group => &mut self.group,
            Key::Name => &mut self.name,
            Key::Version => &mut self.version,
        };
        *slot = Some((parts, raw));
    }

    /// The coordinates the frame's arguments spell, if they name a group
    /// and an artifact: by key, or else in that order with no keys, or
    /// the group first with no key and the name by key. A version given
    /// by key comes before one given by its place.
    fn finish(mut self) -> Option<FoundMap> {
        if let KeyState::Value(key, parts, raw, at) =
            std::mem::replace(&mut self.state, KeyState::Idle)
        {
            self.keep(key, parts, raw, at);
        }
        let by_place = self.unkeyed.take().and_then(Unkeyed::finish);
        let ((group, group_raw), (name, name_raw), version, line) =
            match (self.group, self.name, by_place) {
                (Some(group), Some(name), _) => (group, name, self.version, self.line),
                (None, Some(name), Some(placed)) => (placed.group, name, self.version, placed.line),
                (None, None, Some(placed)) => {
                    let (name, version) = placed.rest?;
                    (placed.group, name, self.version.or(version), placed.line)
                }
                _ => return None,
            };
        let mut symbol = format!("{group_raw}:{name_raw}");
        let version = version.map(|(parts, raw)| {
            if !raw.is_empty() {
                symbol.push(':');
                symbol.push_str(&raw);
            }
            parts
        });
        Some((
            Form::Map {
                group,
                name,
                version,
            },
            symbol,
            line,
        ))
    }
}

fn key_of(word: &str) -> Option<Key> {
    match word {
        "group" => Some(Key::Group),
        "name" => Some(Key::Name),
        "version" => Some(Key::Version),
        _ => None,
    }
}

impl<W: Fn(&str) -> bool> Reader<W> {
    fn token(&mut self, token: Token, line: Option<LineNumber>) {
        self.join_to(&token);
        let Some(token) = self.annotated(token, line) else {
            return;
        };
        if matches!(&token, Token::Ident(word) if OTHER_PROJECTS.contains(&word.as_str())) {
            self.script.configures = true;
        }
        let now = match &token {
            Token::Ident(word) => Last::of(word, self.dialect),
            Token::Newline if self.last == Last::When => Last::When,
            // `version({ … })` is `version { … }`.
            Token::Sym(b'(') if self.last == Last::Version => Last::Version,
            _ => Last::Other,
        };
        let last = std::mem::replace(&mut self.last, now);
        if token == Token::Newline {
            if self.top().holds_statements() && self.statement().count > 0 {
                self.line_ended = true;
            }
            return;
        }
        if self.top().statement.header == Header::Closed {
            // What follows `if (…)` and the like is its body, a statement
            // of its own: braces, which hold statements read as any
            // others, or else one statement.
            self.line_ended = false;
            self.about_next = statement_projects(Projects::Own, &self.top().statement);
            let statement = &mut self.top_mut().statement;
            let locals = statement.locals.take();
            let names = loop_names(&statement.tokens);
            self.end_statement();
            self.loop_next = locals;
            self.take_names(names);
        }
        if std::mem::take(&mut self.line_ended) {
            let continues = self.statement().open_ended
                || matches!(
                    token,
                    // Not `+`, `-`, `!`, `~`, `++` or `--`: outside
                    // brackets, each starts a statement.
                    Token::Sym(b'.' | b'=')
                        | Token::Op
                        | Token::Postfix
                        | Token::Compound
                        | Token::Arrow
                );
            if !continues {
                self.end_statement();
            }
        }
        let token = match token {
            Token::Ident(word) if word == "else" && self.top().holds_statements() => {
                self.end_statement();
                return;
            }
            Token::Sym(b':') if self.at_label() => {
                self.end_statement();
                return;
            }
            Token::Arrow if self.arrow() => return,
            Token::Arrow | Token::At => Token::Op,
            token => token,
        };
        self.track(&token);
        match token {
            Token::Sym(b';') if self.top().holds_statements() => {
                self.end_statement();
                return;
            }
            Token::Sym(b'}') => {
                if self.overflow > 0 {
                    self.overflow -= 1;
                } else if let Some(at) = self.frames.iter().rposition(|frame| frame.open == b'{') {
                    // The brace and every bracket left open inside it.
                    self.close_from(at);
                } else {
                    // No brace is open: the brace ends the statement, and
                    // whatever it left open.
                    self.close_from(1);
                    self.end_statement();
                    return;
                }
            }
            Token::Sym(b')' | b']') => {
                if self.overflow > 0 {
                    self.overflow -= 1;
                } else if matches!(self.top().open, b'(' | b'[') {
                    if self.top().is_subject() {
                        self.last = Last::When;
                    }
                    self.close_from(self.frames.len().saturating_sub(1));
                }
            }
            _ => {}
        }
        self.record(&token, line);
        match token {
            Token::Sym(open @ (b'{' | b'(' | b'[')) => self.open(open, last),
            Token::Str(literal) => self.literal(literal, line),
            _ => {}
        }
    }

    /// Follows the names of a Groovy script for two things that stand in the
    /// middle of a statement: the names a lambda takes, as in
    /// `each((a, b) -> …)`, and a name set inside brackets, as in
    /// `if ((a = b) != null)`.
    fn track(&mut self, token: &Token) {
        if self.dialect != Dialect::Groovy {
            return;
        }
        let now = match token {
            Token::Ident(_) if self.after == After::Dot => After::Member,
            Token::Ident(_) => After::Name,
            Token::Sym(b'.') => After::Dot,
            _ => After::Other,
        };
        let after = std::mem::replace(&mut self.after, now);
        match token {
            Token::Ident(name) => self.names.push(name.clone()),
            // The name of a call.
            Token::Sym(b'(') if matches!(after, After::Name | After::Member) => self.names.clear(),
            Token::Sym(b'(' | b')' | b'[' | b']' | b',' | b'.') | Token::Op | Token::Postfix => {}
            _ => {
                // The default value of a parameter sets nothing.
                let top = self.top();
                let sets = after == After::Name
                    && assigns(token)
                    && !top.holds_statements()
                    && top.binds.is_none();
                let name = self.names.pop().filter(|_| sets);
                self.names.clear();
                if let Some(name) = name {
                    self.set_plain(name, Assigned::Unknown);
                }
            }
        }
    }

    /// Opens a frame for the bracket `open`, just read; `last` came before
    /// it.
    fn open(&mut self, open: u8, last: Last) {
        if self.frames.len() >= MAX_FRAMES {
            self.overflow = self.overflow.saturating_add(1);
            return;
        }
        let mut frame = Frame::new(open);
        frame.after = last;
        if open == b'(' {
            if self.takes_coordinates(last) {
                frame.map.unkeyed = Some(Unkeyed::default());
            }
            frame.binds = self.parameters(last).map(Binds::new);
        }
        if open == b'{' {
            if last == Last::Version {
                self.mark_version_block();
            }
            frame.dependencies = self.declares_dependencies(last);
            frame.projects = self.block_projects();
            frame.locals = self.locals.len();
            frame.sees_from = self.first_seen();
            let around = self.statement_frame();
            frame.in_class = around.in_class || declares_class(&around.statement);
        }
        self.frames.push(frame);
    }

    /// Notes the `version { … }` just opened for every statement around it:
    /// a library may be in any of them, as in `['a:b:1'].each { api(it) {
    /// version { … } } }`. Those around one already noted are noted too.
    fn mark_version_block(&mut self) {
        for frame in self.frames.iter().rev() {
            if let Some(number) = frame.statement.number
                && !self.with_version_block.insert(number)
            {
                break;
            }
        }
    }

    /// The first local name sure to be seen in the block whose `{` was just
    /// read. Of those around it, a Groovy method sees only what is marked
    /// `@Field`, a `buildscript { … }` outside any block sees none, and a
    /// class may hold others of the same name.
    fn first_seen(&mut self) -> LocalNumber {
        let method = self.dialect == Dialect::Groovy;
        let next_local = self.next_local;
        let around = self.statement_frame();
        let runs_first = around.open == 0 && starts_with(&around.statement, &[BUILDSCRIPT]);
        let hides = runs_first || declares_class(&around.statement);
        if hides || method && around.statement.function {
            next_local
        } else {
            around.sees_from
        }
    }

    /// The projects that the block whose `{` was just read may run for.
    fn block_projects(&mut self) -> Projects {
        let around = self.statement_frame();
        let statement = &around.statement;
        // A closure kept in a name runs where it is called.
        let kept = statement
            .tokens
            .iter()
            .any(|token| matches!(token, Token::Sym(b'=') | Token::Compound));
        let is_own = around.open != 0 || statement.count == 1 || starts_with(statement, OWN_BLOCKS);
        if kept || !is_own {
            Projects::Others
        } else {
            statement_projects(around.projects, statement)
        }
    }

    /// Settles what the names of coordinates refer to: a local name in sight
    /// becomes its [`local_key`]. One that the block may not see is not known,
    /// nor is one that is neither local nor [the build's](Self::is_shared).
    fn settle<'a>(&self, parts: impl Iterator<Item = &'a mut Part>) {
        for part in parts {
            let Part::Var(name) = part else {
                continue;
            };
            // The version of a catalog is looked up as it is.
            if name.contains(':') {
                continue;
            }
            match self.local(name) {
                Some((key, Seen::Yes)) => *name = key,
                None if self.may_come_later(name) => *name = format!("{LATER}{name}"),
                None if self.is_shared(name) => {}
                Some((_, Seen::Maybe)) | None => *part = Part::Expr,
            }
        }
    }

    /// Whether `name`, which is no local name in sight, is that of the build.
    /// In Kotlin it is only where the script says so, as `val name by project`
    /// does. Without that, it is a constant of `buildSrc` or the like, as any
    /// name may be in a Groovy script that imports a whole class. A class has
    /// only names of its own.
    fn is_shared(&self, name: &str) -> bool {
        let reads_build = self.dialect == Dialect::Groovy && !self.imports_all;
        self.in_sight.contains_key(name) || reads_build && !self.block().in_class
    }

    /// Whether the file may declare the local name `name` further down, for
    /// the coordinates being read: those in a Kotlin function see it too.
    fn may_come_later(&self, name: &str) -> bool {
        self.dialect == Dialect::Kotlin
            && !self.in_sight.contains_key(name)
            && !self.block().in_class
            && self.frames.iter().any(|frame| frame.statement.function)
    }

    /// Settles the names that [may come later](Self::may_come_later), once
    /// the file has ended.
    fn settle_later<'a>(&self, parts: impl Iterator<Item = &'a mut Part>) {
        for part in parts {
            if let Part::Var(name) = part
                && let Some(later) = name.strip_prefix(LATER)
            {
                match self.local(later) {
                    Some((key, _)) => *name = key,
                    None if self.is_shared(later) => *name = later.to_owned(),
                    None => *part = Part::Expr,
                }
            }
        }
    }

    /// The [`local_key`] of the local name `name`, if one is in sight, and
    /// whether the block being read sees it.
    fn local(&self, name: &str) -> Option<(String, Seen)> {
        let number = (*self.in_sight.get(name)?.last()?)?;
        let seen = if number < self.block().sees_from {
            Seen::Maybe
        } else {
            Seen::Yes
        };
        Some((local_key(number, name), seen))
    }

    /// Adds what a `+` joins to coordinates: a string as it is, anything
    /// else as an expression not worked out. Notes a call that changes them.
    fn join_to(&mut self, token: &Token) {
        self.join = match (self.join, token) {
            // Outside brackets, a `+` on the next line joins nothing.
            (Join::Coordinates(_), Token::Newline) if self.top().holds_statements() => Join::None,
            (join, Token::Newline) => join,
            (Join::Coordinates(at), Token::Plus) => Join::Plus(at),
            (Join::Coordinates(at), Token::Sym(b'.')) => Join::Dot(at),
            (Join::Dot(at), Token::Ident(method)) => {
                if let Some(declaration) = self.script.declarations.get_mut(at) {
                    declaration.version_changes |= changes_text(method);
                }
                Join::None
            }
            (Join::Plus(at), token) => {
                let mut joined = match token {
                    Token::Str(literal) => literal.parts.clone(),
                    _ => Vec::new(),
                };
                self.settle(joined.iter_mut());
                let Some(declaration) = self.script.declarations.get_mut(at) else {
                    return;
                };
                if let Form::Notation(parts) = &mut declaration.form {
                    if let Token::Str(literal) = token {
                        parts.append(&mut joined);
                        declaration.symbol.push_str(&literal.raw);
                        self.join = Join::Coordinates(at);
                        return;
                    }
                    parts.push(Part::Expr);
                }
                Join::None
            }
            _ => Join::None,
        };
    }

    /// Whether the `(` just read may take a group, a name and a version
    /// with no keys. Kotlin alone has such calls: `create`, and where
    /// dependencies are declared `module` and those that start a
    /// statement, as `implementation` does. `listOf` and the like declare
    /// nothing.
    fn takes_coordinates(&mut self, last: Last) -> bool {
        let module = last == Last::Module && self.statement_frame().dependencies;
        let top = self.top();
        self.dialect == Dialect::Kotlin
            && (last == Last::Create
                || module
                || top.dependencies
                    && match top.statement.tokens.as_slice() {
                        [Token::Str(_), _] => true,
                        [Token::Ident(name), _] => !name.ends_with("Of"),
                        _ => false,
                    })
    }

    /// Whether the `{` just read opens a block that declares dependencies.
    fn declares_dependencies(&mut self, last: Last) -> bool {
        let around = self.statement_frame();
        match last {
            Last::Dependencies => true,
            Last::Inner | Last::When => around.dependencies,
            // The body of an `if`, a loop or a branch starts a statement.
            _ => around.dependencies && around.statement.count == 1,
        }
    }

    /// Whether the reader is among the arguments of a call that is
    /// [`NOT_DECLARING`]: in its parentheses, or in a statement that starts
    /// with it.
    fn is_not_declaring(&self) -> bool {
        for frame in self.frames.iter().rev() {
            if frame.holds_statements() {
                return frame.statement.is_not_declaring();
            }
            if frame.after == Last::NotDeclaring {
                return true;
            }
        }
        false
    }

    /// Takes in a token of an annotation before a statement, as `@Field`
    /// is in `@Field String name = …`, so that the statement is read as
    /// if the annotation were not there. Returns any other token. A
    /// string among an annotation's arguments is still read for
    /// coordinates, as in `@Grab('group:name:1.0')`.
    fn annotated(&mut self, token: Token, line: Option<LineNumber>) -> Option<Token> {
        let (next, token) = match (self.annotation, token) {
            (Annotation::None, Token::At) if self.starts_statement() => {
                if std::mem::take(&mut self.line_ended) {
                    self.end_statement();
                }
                (Annotation::At, None)
            }
            (Annotation::None, token) => return Some(token),
            (Annotation::At, Token::Ident(_)) => (Annotation::Name, None),
            (Annotation::Name, Token::Sym(b'.' | b':')) => (Annotation::At, None),
            (Annotation::Name, Token::Sym(b'(')) => (Annotation::Arguments(1), None),
            (Annotation::At | Annotation::Name, token) => (Annotation::None, Some(token)),
            (Annotation::Arguments(depth), Token::Sym(b'(')) => {
                (Annotation::Arguments(depth.saturating_add(1)), None)
            }
            (Annotation::Arguments(depth), Token::Sym(b')')) => match depth.checked_sub(1) {
                Some(depth) if depth > 0 => (Annotation::Arguments(depth), None),
                _ => (Annotation::None, None),
            },
            // No annotation's arguments hold these: a parenthesis was
            // left open.
            (Annotation::Arguments(_), token @ Token::Sym(b'{' | b'}' | b';')) => {
                (Annotation::None, Some(token))
            }
            (arguments @ Annotation::Arguments(_), Token::Str(literal)) => {
                self.literal(literal, line);
                (arguments, None)
            }
            (arguments @ Annotation::Arguments(_), _) => (arguments, None),
        };
        self.annotation = next;
        token
    }

    /// Whether the next token starts a statement: none is being read, or
    /// a line has ended in the one being read, which no `@` continues.
    fn starts_statement(&self) -> bool {
        let top = self.top();
        top.holds_statements() && (top.statement.count == 0 || self.line_ended)
    }

    /// Whether the statement being read is the label of a Groovy
    /// `switch`, as far as its `:`.
    fn at_label(&self) -> bool {
        let top = self.top();
        top.holds_statements() && starts_with(&top.statement, LABELS)
    }

    /// Takes in a `->` between statements. What comes before it is the
    /// condition of a branch, or else the names a closure or a lambda
    /// takes, which are then not known; a statement starts after it.
    /// Returns false for a `->` in a declaration, after `=` or in brackets,
    /// where it is part of a type or a value and no more than an operator.
    /// The names that a Groovy lambda takes there are not known until the
    /// statement ends.
    fn arrow(&mut self) -> bool {
        let lambda = std::mem::take(&mut self.names);
        let top = self.top();
        if !top.holds_statements() {
            self.take_names(lambda);
            return false;
        }
        let statement = &top.statement;
        if top.holds_branches() || starts_with(statement, LABELS) {
            self.end_statement();
            return true;
        }
        let names = taken_names(statement, self.dialect);
        if names.is_none() && (statement.declares || statement.tokens.iter().any(assigns)) {
            self.take_names(lambda);
            return false;
        }
        self.end_statement();
        self.take_names(names.unwrap_or_default());
        true
    }

    /// How the `(` just read names parameters, if it opens the parameter
    /// list of a function the statement declares, or that of a `catch` or a
    /// Kotlin function with no name; `last` came before it.
    fn parameters(&self, last: Last) -> Option<Parameters> {
        if last == Last::Takes {
            return Some(match self.dialect {
                Dialect::Kotlin => Parameters::BeforeColon,
                Dialect::Groovy => Parameters::SecondOfTwo,
            });
        }
        let top = self.top();
        let statement = &top.statement;
        if !top.holds_statements() || statement.count != statement.tokens.len() {
            return None;
        }
        let [before @ .., Token::Sym(b'(')] = statement.tokens.as_slice() else {
            return None;
        };
        if self.dialect == Dialect::Kotlin {
            // `fun name(`, with modifiers before `fun` and a receiver or
            // type parameters after it.
            let fun = before
                .iter()
                .position(|token| matches!(token, Token::Ident(word) if word == "fun"))?;
            let (modifiers, named) = before.split_at(fun);
            let modified = modifiers
                .iter()
                .all(|token| matches!(token, Token::Ident(_)));
            let declared = modified
                && !named
                    .iter()
                    .any(|token| matches!(token, Token::Sym(b'(' | b'=' | b':') | Token::Compound));
            return declared.then_some(Parameters::BeforeColon);
        }
        let named = after_modifiers(before);
        let keyword = |word: &String| KEYWORDS.contains(&word.as_str());
        match named {
            [Token::Ident(name)] if named.len() < before.len() && !keyword(name) => {
                Some(Parameters::Last)
            }
            [kind @ .., Token::Ident(name)] if is_type(kind) && !keyword(name) => {
                Some(Parameters::Last)
            }
            [Token::Ident(kind), Token::Ident(name)] if !keyword(kind) && !keyword(name) => {
                Some(Parameters::SecondOfTwo)
            }
            _ => None,
        }
    }

    fn top(&self) -> &Frame {
        self.frames
            .last()
            .expect("the file's frame is never closed")
    }

    fn top_mut(&mut self) -> &mut Frame {
        self.frames
            .last_mut()
            .expect("the file's frame is never closed")
    }

    /// The innermost frame that holds statements.
    fn block(&self) -> &Frame {
        self.frames
            .iter()
            .rev()
            .find(|frame| frame.holds_statements())
            .expect("the file's frame holds statements")
    }

    /// The same, to change.
    fn statement_frame(&mut self) -> &mut Frame {
        self.frames
            .iter_mut()
            .rev()
            .find(|frame| frame.holds_statements())
            .expect("the file's frame holds statements")
    }

    fn statement(&mut self) -> &mut Statement {
        &mut self.statement_frame().statement
    }

    /// Closes the frame at `at` and every frame inside it. The file's
    /// frame, at 0, is never closed.
    fn close_from(&mut self, at: usize) {
        while self.frames.len() > at.max(1) {
            if self.top().holds_statements() {
                self.end_statement();
            }
            if let Some(frame) = self.frames.pop() {
                self.finish(frame);
            }
        }
    }

    /// Takes in one token of the current statement and the innermost frame.
    fn record(&mut self, token: &Token, line: Option<LineNumber>) {
        let about = std::mem::take(&mut self.about_next);
        let locals = self.loop_next.take().unwrap_or(self.locals.len());
        let in_brackets = !self.top().holds_statements();
        let number = self.next_statement;
        let statement = self.statement();
        let first = statement.count == 0;
        let assigns = matches!(token, Token::Sym(b'=') | Token::Compound);
        if statement.count == 1 && *token == Token::Sym(b'(') && starts_with(statement, CONTROLS) {
            statement.header = Header::Open;
        } else if statement.header == Header::Open && !in_brackets && *token == Token::Sym(b')') {
            statement.header = Header::Closed;
        }
        if first {
            statement.number = Some(number);
            statement.line = line;
            statement.about = about;
            statement.locals = Some(locals);
            if let Token::Ident(word) = token {
                statement.declares = MODIFIERS.contains(&word.as_str());
                if !KEYWORDS.contains(&word.as_str()) {
                    statement.head = Head::Pending(word.clone());
                }
            }
        } else if statement.count == 1
            && let Head::Pending(name) = std::mem::take(&mut statement.head)
        {
            statement.head = if matches!(
                token,
                Token::Sym(b'(' | b'{') | Token::Str(_) | Token::Ident(_)
            ) {
                Head::Call(name)
            } else {
                Head::None
            };
        } else if statement.count == 2
            && assigns
            && matches!(statement.tokens.get(1), Some(Token::Ident(_)))
        {
            // `String name = …` declares a name: its type is no call.
            statement.head = Head::None;
        }
        if statement.declares {
            statement.listing = match (std::mem::take(&mut statement.listing), token) {
                _ if in_brackets => Listing::Elsewhere,
                (_, Token::Sym(b',')) => Listing::AfterComma,
                (Listing::AfterComma, Token::Ident(name)) => Listing::Name(name.clone()),
                (Listing::Name(name), Token::Sym(b'=')) => {
                    statement.also_set.push(name);
                    Listing::Elsewhere
                }
                _ => Listing::Elsewhere,
            };
        }
        if statement.tokens.len() < MAX_STATEMENT_TOKENS {
            statement.tokens.push(token.clone());
        }
        statement.count = statement.count.saturating_add(1);
        // An import ends at its line, though its last token may be a `*`.
        statement.open_ended = !starts_with(statement, &["import"])
            && (assigns
                || matches!(
                    token,
                    Token::Sym(b',' | b':' | b'.') | Token::Op | Token::Plus | Token::Sign
                ));
        let head = first && matches!(statement.head, Head::Pending(_));
        let configures = calls_project(&statement.tokens);
        self.script.configures |= configures;
        if first {
            self.next_statement = number.next();
        }

        let top = self.top_mut();
        top.map.token(token, line);
        if let Some(binds) = &mut top.binds {
            binds.token(token);
        }
        if head {
            // `implementation group: …`: the head's arguments follow.
            top.map.at_argument = true;
        }
    }

    /// Takes in a string literal: coordinates, if it holds a colon and is
    /// not the end of those before it.
    fn literal(&mut self, literal: Literal, line: Option<LineNumber>) {
        if self.join != Join::None
            || !literal.has_colon()
            || !self.may_want_notation(&literal.parts)
            || self.is_not_declaring()
        {
            return;
        }
        let around = self.statement_frame();
        let owner = around.statement.number;
        let scope = scope_of(&around.statement);
        let projects = statement_projects(around.projects, &around.statement);
        let mut form = Form::Notation(literal.parts);
        self.settle(form.parts_mut());
        self.join = Join::Coordinates(self.script.declarations.len());
        self.owners.push(owner);
        self.script.declarations.push(Declaration {
            form,
            projects,
            scope,
            line,
            symbol: literal.raw,
            version_changes: false,
        });
    }

    /// Whether a notation may name a wanted group: false only when its
    /// group, the text before the first colon, is written out and is not
    /// wanted.
    fn may_want_notation(&self, notation: &[Part]) -> bool {
        let Some(Part::Text(text)) = notation.first() else {
            return true;
        };
        text.split_once(':')
            .is_none_or(|(group, _)| (self.wanted)(group))
    }

    /// Whether `group` may be a wanted one: false only when it is written
    /// out and is not wanted.
    fn may_want_group(&self, group: &[Part]) -> bool {
        match group {
            [Part::Text(text)] => (self.wanted)(text),
            _ => true,
        }
    }

    /// Ends the statement of the innermost frame that holds statements.
    fn end_statement(&mut self) {
        let frame = self.statement_frame();
        let statement = std::mem::take(&mut frame.statement);
        let map = std::mem::replace(&mut frame.map, MapArgs::starting());
        let projects = frame.projects;
        self.names.clear();
        self.take_statement(&statement, map, projects);
    }

    /// Ends a frame just closed: the names its block declares, or its
    /// arguments.
    fn finish(&mut self, frame: Frame) {
        if frame.holds_statements() {
            self.forget_after(frame.locals);
        } else {
            if let Some(found) = frame.map.finish()
                && frame.after != Last::NotDeclaring
                && !self.is_not_declaring()
            {
                let around = self.statement_frame();
                let owner = around.statement.number;
                let scope = scope_of(&around.statement);
                let projects = statement_projects(around.projects, &around.statement);
                self.take_map(found, scope, projects, owner);
            }
            if let Some(binds) = frame.binds {
                let statement = self.statement();
                statement.function |= binds.parameters != Parameters::SecondOfTwo;
                self.take_names(binds.finish());
            }
        }
    }

    /// Declares names that a function, a closure or a loop takes, or that the
    /// script imports.
    fn take_names(&mut self, names: Vec<String>) {
        for name in names {
            self.declare_local(name, Some(Assigned::Unknown));
        }
    }

    /// Takes all but the first `kept` local names out of sight.
    fn forget_after(&mut self, kept: usize) {
        while self.locals.len() > kept {
            let Some(name) = self.locals.pop() else {
                break;
            };
            if let Entry::Occupied(mut numbers) = self.in_sight.entry(name) {
                numbers.get_mut().pop();
                if numbers.get().is_empty() {
                    numbers.remove();
                }
            }
        }
    }

    /// Takes in a statement that has ended, in a block for `around`.
    fn take_statement(&mut self, statement: &Statement, map: MapArgs, around: Projects) {
        let projects = statement_projects(around, statement);
        if !statement.is_not_declaring()
            && let Some(found) = map.finish()
        {
            self.take_map(found, scope_of(statement), projects, statement.number);
        }
        if let Some((form, symbol)) = catalog_library(statement) {
            let declaration = Declaration {
                form,
                projects,
                scope: None,
                line: statement.line,
                symbol,
                version_changes: false,
            };
            self.declare(declaration, statement.number);
        }
        if let Some(locals) = statement.locals {
            self.forget_after(locals);
        }
        if let Some((key, value)) = catalog_version(statement) {
            hold(&mut self.script.locals, key, value);
            return;
        }
        if let [Token::Ident(import), Token::Ident(of_members), path @ ..] =
            statement.tokens.as_slice()
            && import == "import"
            && of_members == "static"
        {
            match path.last() {
                Some(Token::Ident(name)) => self.take_names(vec![name.clone()]),
                _ => self.imports_all |= !is_platform(path),
            }
            return;
        }
        for Set {
            name,
            value,
            target,
        } in sets(statement)
        {
            match (target, value) {
                (Target::Declared, value) => self.declare_local(name, value),
                (Target::Delegated, value) => {
                    self.see(name.clone(), None);
                    if let Some(value) = value {
                        self.set_shared(name, value);
                    }
                }
                (Target::Plain, Some(value)) => self.set_plain(name, value),
                (Target::Shared, Some(value)) => self.set_shared(name, value),
                (Target::Plain | Target::Shared, None) => {}
            }
        }
    }

    /// Gives a value to a name by itself: the local one in sight, or else
    /// that of the build, or both where the block may not see the local one.
    fn set_plain(&mut self, name: String, value: Assigned) {
        if let Some((key, seen)) = self.local(&name) {
            hold(&mut self.script.locals, key, value.clone());
            if seen == Seen::Yes {
                return;
            }
        }
        self.set_shared(name, value);
    }

    /// Gives a value to a name of the build.
    fn set_shared(&mut self, name: String, value: Assigned) {
        // No reference reads a name with a `:`, which `ext['a:b']` can set.
        if !name.contains(':') {
            hold(&mut self.script.shared, name, value);
        }
    }

    /// Declares a local name in the innermost block, with its value if it is
    /// given one.
    fn declare_local(&mut self, name: String, value: Option<Assigned>) {
        let number = self.next_local;
        self.next_local = number.next();
        if let Some(value) = value {
            hold(&mut self.script.locals, local_key(number, &name), value);
        }
        self.see(name, Some(number));
    }

    /// Puts a name in sight in the innermost block.
    fn see(&mut self, name: String, number: Option<LocalNumber>) {
        self.in_sight.entry(name.clone()).or_default().push(number);
        self.locals.push(name);
    }

    fn take_map(
        &mut self,
        (form, symbol, line): FoundMap,
        scope: Option<String>,
        projects: Projects,
        owner: Option<StatementNumber>,
    ) {
        let declaration = Declaration {
            form,
            projects,
            scope,
            line,
            symbol,
            version_changes: false,
        };
        self.declare(declaration, owner);
    }

    /// Keeps coordinates given as a group and a name in the statement
    /// `owner`, if the group may be wanted.
    fn declare(&mut self, mut declaration: Declaration, owner: Option<StatementNumber>) {
        if let Form::Map { group, .. } = &declaration.form
            && !self.may_want_group(group)
        {
            return;
        }
        self.settle(declaration.form.parts_mut());
        self.owners.push(owner);
        self.script.declarations.push(declaration);
    }
}

/// Keeps what a name is given. One given two different things is unknown.
fn hold(names: &mut HashMap<String, Assigned>, name: String, value: Assigned) {
    match names.entry(name) {
        Entry::Occupied(mut held) => {
            if *held.get() != value {
                held.insert(Assigned::Unknown);
            }
        }
        Entry::Vacant(free) => {
            free.insert(value);
        }
    }
}

/// Whether a string's method `method` gives another text, as in
/// `'a:b:VERSION'.replace('VERSION', name)` and `"a:b:%s".format(name)`.
fn changes_text(method: &str) -> bool {
    method.starts_with("replace") || method.starts_with("format")
}

/// What stands for the local name `name`, the script's declaration number
/// `number`, in coordinates and in [`Script::locals`]. It holds a `:`, as a
/// [`catalog_key`] does and no other name.
fn local_key(LocalNumber(number): LocalNumber, name: &str) -> String {
    format!("{number}:{name}")
}

/// The projects that `statement`, in a block for `around`, may be about: any
/// if it names others, as `project(':app').dependencies.add(…)` does.
fn statement_projects(around: Projects, statement: &Statement) -> Projects {
    let names_others = statement.tokens.iter().any(
        |token| matches!(token, Token::Ident(word) if OTHER_PROJECTS.contains(&word.as_str())),
    );
    if names_others || calls_project(&statement.tokens) {
        Projects::Others
    } else {
        around.max(statement.about)
    }
}

/// Whether a statement starts with one of [`CONFIGURING_CALLS`] and what it
/// is given.
fn calls_project(tokens: &[Token]) -> bool {
    matches!(
        tokens,
        [Token::Ident(call), Token::Sym(b'(') | Token::Ident(_), ..]
            if CONFIGURING_CALLS.contains(&call.as_str())
    )
}

/// The configuration a statement declares libraries in: the call it starts
/// with, as in `implementation(…)`, or the string in `"implementation"(…)`
/// and `add("implementation", …)`. Any other call, such as `force`, is
/// taken for one too. A library added to a catalog, with `library(…)` or
/// the older `alias(…).to(…)`, has none.
fn scope_of(statement: &Statement) -> Option<String> {
    // Checked before a name is read: one call may declare many libraries.
    let short = |name: &str| name.len() <= MAX_SCOPE_LEN;
    let usable = |name: &Literal| short(&name.raw) && !name.has_colon();
    let named = |name: &Literal| name.plain().filter(|text| !text.is_empty());
    let tokens = statement.tokens.as_slice();
    // The call, and the first of its arguments if that is a string and
    // more follow.
    let first = match tokens {
        [
            Token::Ident(call),
            Token::Sym(b'('),
            Token::Str(first),
            Token::Sym(b','),
            ..,
        ]
        | [Token::Ident(call), Token::Str(first), Token::Sym(b','), ..]
            if usable(first) =>
        {
            Some((call.as_str(), first))
        }
        _ => None,
    };
    match (first, tokens) {
        (Some(("add", name)), _) => named(name),
        (_, [Token::Str(name), Token::Sym(b'('), ..]) if usable(name) => named(name),
        (Some((CATALOG_LIBRARY, _)), _) => None,
        (_, [Token::Ident(call), ..]) if call == "add" => None,
        (
            _,
            [
                Token::Ident(call),
                Token::Sym(b'('),
                Token::Str(_),
                Token::Sym(b')'),
                Token::Sym(b'.'),
                Token::Ident(to),
                ..,
            ],
        ) if call == "alias" && to == "to" => None,
        _ => {
            let call = statement.head.call().filter(|call| short(call));
            call.map(str::to_owned)
        }
    }
}

/// The call that names a version in a catalog a settings script builds:
/// `version("bc", "1.78")`. In one it reads from a file, the call takes the
/// place of the file's version of that name.
const CATALOG_VERSION: &str = "version";

/// The call that adds a library to such a catalog.
const CATALOG_LIBRARY: &str = "library";

/// What stands for the version called `alias` among a script's names. It
/// holds a `:`, which no other name kept does.
pub(super) fn catalog_key(alias: &str) -> String {
    format!("{CATALOG_VERSION}:{}", normalized(alias))
}

/// The version a statement names in a catalog, as [`catalog_key`] has it.
/// One given in a block, as in `version("bc") { strictly("1.78") }`, is not
/// known.
fn catalog_version(statement: &Statement) -> Option<(String, Assigned)> {
    let complete = statement.count == statement.tokens.len();
    match statement.tokens.as_slice() {
        [
            Token::Ident(call),
            Token::Sym(b'('),
            Token::Str(alias),
            Token::Sym(b','),
            value @ ..,
            Token::Sym(b')'),
        ]
        | [
            Token::Ident(call),
            Token::Str(alias),
            Token::Sym(b','),
            value @ ..,
        ] if call == CATALOG_VERSION => {
            Some((catalog_key(&alias.plain()?), value_of(value, complete)))
        }
        [
            Token::Ident(call),
            Token::Sym(b'('),
            Token::Str(alias),
            Token::Sym(b')'),
            Token::Sym(b'{'),
            ..,
        ] if call == CATALOG_VERSION => Some((catalog_key(&alias.plain()?), Assigned::Unknown)),
        _ => None,
    }
}

/// The library a statement adds to a catalog that a settings script
/// builds: `library("alias", "group", "name")`, then `.version("…")` or
/// `.versionRef("…")`. With any other end, its version is not known.
fn catalog_library(statement: &Statement) -> Option<(Form, String)> {
    let ([
        Token::Ident(call),
        Token::Sym(b'('),
        Token::Str(_),
        Token::Sym(b','),
        Token::Str(group),
        Token::Sym(b','),
        Token::Str(name),
        Token::Sym(b')'),
        rest @ ..,
    ]
    | [
        Token::Ident(call),
        Token::Str(_),
        Token::Sym(b','),
        Token::Str(group),
        Token::Sym(b','),
        Token::Str(name),
        rest @ ..,
    ]) = statement.tokens.as_slice()
    else {
        return None;
    };
    if call != CATALOG_LIBRARY {
        return None;
    }
    let mut symbol = format!("{}:{}", group.raw, name.raw);
    let version = match rest {
        [
            Token::Sym(b'.'),
            Token::Ident(call),
            Token::Sym(b'('),
            Token::Str(version),
            Token::Sym(b')'),
        ] => match (call.as_str(), version.plain()) {
            ("version", _) => {
                symbol.push(':');
                symbol.push_str(&version.raw);
                Some(version.parts.clone())
            }
            ("versionRef", Some(alias)) => Some(vec![Part::Var(catalog_key(&alias))]),
            _ => None,
        },
        _ => None,
    };
    let form = Form::Map {
        group: group.parts.clone(),
        name: name.parts.clone(),
        version,
    };
    Some((form, symbol))
}

/// A name a statement sets.
struct Set {
    name: String,
    /// `None` for a declaration that gives it nothing, as `def name` does.
    value: Option<Assigned>,
    target: Target,
}

/// What a statement sets a name on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// Nothing: it declares a local name.
    Declared,
    /// A name of the build that it declares in the script too, as
    /// `val name by project` does.
    Delegated,
    /// The name by itself, as in `name = …`: the local one in sight, or else
    /// that of the build.
    Plain,
    /// Something, as in `ext.name = …`: the name is that of the build.
    Shared,
}

impl Set {
    fn new(name: &str, value: Assigned, target: Target) -> Self {
        Self {
            name: name.to_owned(),
            value: Some(value),
            target,
        }
    }
}

/// The names a statement sets.
///
/// A value is known only for a name given one plain string. Every other
/// name the statement sets is listed as unknown, so that another value of
/// the same name is not taken for it: the names after the first in
/// `def a = '1', b = '2'` and `a = b = '1'`, the names in `val (a, b) = …`,
/// and the name of a declaration the reader does not follow.
fn sets(statement: &Statement) -> Vec<Set> {
    let complete = statement.count == statement.tokens.len();
    let tokens = after_modifiers(&statement.tokens);
    let target = if statement.declares {
        Target::Declared
    } else {
        Target::Plain
    };
    let unknown = |name: &String| Set::new(name, Assigned::Unknown, target);
    let mut set: Vec<_> = statement.also_set.iter().map(unknown).collect();
    let in_parentheses = match tokens {
        [Token::Sym(b'('), names @ ..] => {
            let mut parts = names.splitn(2, |token| *token == Token::Sym(b')'));
            let names = parts.next().unwrap_or_default();
            let assigned = matches!(parts.next(), Some([Token::Sym(b'='), ..]));
            (assigned || statement.declares).then_some(names)
        }
        _ => None,
    };
    if let Some(names) = in_parentheses {
        // `val (a, b) = …`: each name gets a part of the value.
        set.extend(names.iter().filter_map(|token| match token {
            Token::Ident(name) => Some(unknown(name)),
            _ => None,
        }));
        return set;
    }
    set.extend(first_set(tokens, complete, target));
    // What stands between two `=` is set too.
    let mut pieces = tokens.split(assigns).skip(1).peekable();
    while let Some(piece) = pieces.next() {
        if pieces.peek().is_some() {
            set.extend(target_of(piece, Assigned::Unknown, Target::Plain));
        }
    }
    set
}

/// Whether `token` gives what is before it a value.
fn assigns(token: &Token) -> bool {
    matches!(token, Token::Sym(b'=') | Token::Compound)
}

/// `tokens` after the [`MODIFIERS`] they start with, of which the last
/// token is never one, nor is the `String` of `String[]`.
fn after_modifiers(mut tokens: &[Token]) -> &[Token] {
    while let [Token::Ident(word), rest @ ..] = tokens
        && MODIFIERS.contains(&word.as_str())
        && !matches!(rest, [] | [Token::Sym(b'['), ..])
    {
        tokens = rest;
    }
    tokens
}

/// Whether an import's `path` is that of a class of Java or Gradle, which
/// holds no version of a build's own.
fn is_platform(path: &[Token]) -> bool {
    let is = |token: Option<&Token>, name: &str| matches!(token, Some(Token::Ident(word)) if word == name);
    is(path.first(), "java") || is(path.first(), "org") && is(path.get(2), "gradle")
}

/// Whether `tokens` is the type of a name that follows it: its package, if
/// any, its own name, which starts with a capital as that of a call does not,
/// then type arguments or `[]`, if any.
fn is_type(tokens: &[Token]) -> bool {
    let is_name =
        |token: &Token| matches!(token, Token::Ident(word) if word.starts_with(char::is_uppercase));
    let Some(at) = tokens.iter().position(is_name) else {
        return false;
    };
    let (package, own) = tokens.split_at(at);
    let inside = |token: &Token| {
        matches!(
            token,
            Token::Ident(_) | Token::Sym(b'.' | b',' | b'[' | b']') | Token::Op | Token::Postfix
        )
    };
    let ends = |token: &Token| is_name(token) || matches!(token, Token::Sym(b']') | Token::Postfix);
    package.len() % 2 == 0
        && is_path(package)
        && own.iter().all(inside)
        && own.last().is_some_and(ends)
}

/// Whether a statement declares a class or the like: one of [`CLASSES`] and
/// a name, after nothing but words.
fn declares_class(statement: &Statement) -> bool {
    statement
        .tokens
        .windows(2)
        .map_while(|pair| match pair {
            [Token::Ident(word), Token::Ident(_)] => Some(word),
            _ => None,
        })
        .any(|word| CLASSES.contains(&word.as_str()))
}

/// Whether a statement's first token is one of `words`.
fn starts_with(statement: &Statement, words: &[&str]) -> bool {
    matches!(statement.tokens.first(), Some(Token::Ident(word)) if words.contains(&word.as_str()))
}

/// The names a `for` gives each turn of its loop, from the tokens it starts
/// with: those before `in`, `:` or, in a counted loop, `=`. Their types are
/// listed with them, which hides nothing a script reads.
fn loop_names(tokens: &[Token]) -> Vec<String> {
    let range = match tokens {
        [Token::Ident(word), Token::Sym(b'('), range @ ..] if word == "for" => range,
        _ => return Vec::new(),
    };
    let ends = |token: &Token| match token {
        Token::Ident(word) => word == "in",
        Token::Sym(b':' | b'=' | b';') => true,
        _ => false,
    };
    let Some(end) = range.iter().position(ends) else {
        return Vec::new();
    };
    range
        .iter()
        .take(end)
        .filter_map(|token| match token {
            Token::Ident(name) if !KEYWORDS.contains(&name.as_str()) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

/// The names a closure or a lambda takes, when `statement` is all there
/// is before its `->` and is nothing else: names, with `,` between them,
/// each with or without a type, in parentheses or not, and in Groovy with
/// `def` or `final`. Their types are listed with them.
fn taken_names(statement: &Statement, dialect: Dialect) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for token in &statement.tokens {
        match token {
            Token::Ident(word)
                if dialect == Dialect::Groovy && MODIFIERS.contains(&word.as_str()) => {}
            Token::Ident(name) if !KEYWORDS.contains(&name.as_str()) => names.push(name.clone()),
            Token::Sym(b',' | b':' | b'(' | b')' | b'[' | b']' | b'.')
            | Token::Op
            | Token::Postfix => {}
            _ => return None,
        }
    }
    Some(names)
}

/// The first name `tokens` sets and what it gives it. `tokens` is a
/// statement after its `def`, `val` and the like, and is one of:
///
/// - a [target](target_of), then `=` and a value;
/// - the same with `+=` or the like for `=`, or with a keyword before the
///   name, as in `return name = …`, which gives a value not known;
/// - `ext.set("name", …)`, `setProperty("name", …)` or `putAt("name", …)`, on
///   anything or on nothing, with or without parentheses;
/// - a declaration `name by …`;
/// - a declaration that is none of these, which gives a value not known, or
///   none if the name is all there is.
///
/// `by_itself` is what a name with nothing before it is set on.
fn first_set(tokens: &[Token], complete: bool, by_itself: Target) -> Option<Set> {
    let declares = by_itself == Target::Declared;
    if declares && let Some((name, delegate)) = delegated(tokens) {
        return Some(delegated_set(name, delegate, complete));
    }
    if let Some(at) = tokens.iter().position(assigns) {
        let (target, rest) = tokens.split_at(at);
        let value = match (target, rest) {
            // `return name = …` and the like: the word is no type.
            ([Token::Ident(word), _], _) if KEYWORDS.contains(&word.as_str()) => Assigned::Unknown,
            (_, [Token::Sym(b'='), value @ ..]) => value_of(value, complete),
            _ => Assigned::Unknown,
        };
        if let Some(set) = target_of(target, value, by_itself) {
            return Some(set);
        }
    }
    if let Some(set) = set_call(tokens, complete) {
        return Some(set);
    }
    match tokens {
        [Token::Ident(name), rest @ ..] if declares && !KEYWORDS.contains(&name.as_str()) => {
            Some(Set {
                name: name.clone(),
                value: (!rest.is_empty()).then_some(Assigned::Unknown),
                target: by_itself,
            })
        }
        _ => None,
    }
}

/// The name that `target`, all there is before an `=`, gives `value`. It is
/// one of:
///
/// - `name`, `name: Type` or `Type name`, the last of which declares it, with
///   any [type](is_type);
/// - `ext.name`, `ext.'name'` or `ext["name"]`, on `ext` or anything else.
fn target_of(target: &[Token], value: Assigned, by_itself: Target) -> Option<Set> {
    match target {
        [Token::Ident(name)]
        | [Token::Ident(name), Token::Sym(b':'), Token::Ident(_)]
        | [
            Token::Ident(name),
            Token::Sym(b':'),
            Token::Ident(_),
            Token::Postfix,
        ] => Some(Set::new(name, value, by_itself)),
        [Token::Ident(kind), Token::Ident(name)] => {
            let declares = !KEYWORDS.contains(&kind.as_str());
            let target = if declares {
                Target::Declared
            } else {
                by_itself
            };
            Some(Set::new(name, value, target))
        }
        [kind @ .., Token::Ident(name)] if is_type(kind) => {
            Some(Set::new(name, value, Target::Declared))
        }
        [.., Token::Sym(b'.'), Token::Ident(name)] => Some(Set::new(name, value, Target::Shared)),
        [.., Token::Sym(b'.'), Token::Str(name)]
        | [.., Token::Sym(b'['), Token::Str(name), Token::Sym(b']')] => {
            Some(Set::new(&name.plain()?, value, Target::Shared))
        }
        _ => None,
    }
}

/// What the declaration `name by delegate` sets. By a [path to a
/// project](is_project_path), it reads the name of the build. By `extra(…)`,
/// it gives that a value. Anything else, such as a map, gives a local name a
/// value not known.
fn delegated_set(name: String, delegate: &[Token], complete: bool) -> Set {
    let path = delegate.split(|token| matches!(token, Token::Sym(b'(' | b'{')));
    let (value, target) = match delegate {
        [
            Token::Ident(extra),
            Token::Sym(b'('),
            inside @ ..,
            Token::Sym(b')'),
        ] if extra == "extra" => (Some(value_of(inside, complete)), Target::Delegated),
        path if complete && is_project_path(path) => (None, Target::Delegated),
        _ if path.into_iter().next().is_some_and(is_extra_path) => {
            (Some(Assigned::Unknown), Target::Delegated)
        }
        _ => (Some(Assigned::Unknown), Target::Declared),
    };
    Set {
        name,
        value,
        target,
    }
}

/// What `value`, all that a statement gives a name, holds: known when it
/// is one plain string and `complete`, with no token of the statement
/// left out.
fn value_of(value: &[Token], complete: bool) -> Assigned {
    match value {
        [Token::Str(literal)] if complete => {
            literal.plain().map_or(Assigned::Unknown, Assigned::Value)
        }
        _ => Assigned::Unknown,
    }
}

/// `name by …`, with an optional type such as `: String?` between: the
/// name and what follows `by`.
fn delegated(tokens: &[Token]) -> Option<(String, &[Token])> {
    let [Token::Ident(name), rest @ ..] = tokens else {
        return None;
    };
    let by = rest
        .iter()
        .position(|token| matches!(token, Token::Ident(word) if word == "by"))?;
    let (before, delegate) = rest.split_at(by);
    let assigns = |token: &Token| matches!(token, Token::Sym(b'=') | Token::Compound);
    let typed = match before {
        [] => true,
        [Token::Sym(b':'), kind @ ..] => !kind.iter().any(assigns),
        _ => false,
    };
    typed.then(|| (name.clone(), delegate.get(1..).unwrap_or_default()))
}

/// The name a call such as `ext.set("name", …)` sets, and what it gives it.
fn set_call(tokens: &[Token], complete: bool) -> Option<Set> {
    let is_set = |token: &Token| matches!(token, Token::Ident(method) if matches!(method.as_str(), "set" | "setProperty" | "putAt"));
    let at = tokens.iter().position(is_set)?;
    let (before, call) = tokens.split_at(at);
    if !matches!(before.last(), None | Some(Token::Sym(b'.'))) {
        return None;
    }
    let (name, value) = match call {
        [
            _,
            Token::Sym(b'('),
            Token::Str(name),
            Token::Sym(b','),
            value @ ..,
            Token::Sym(b')'),
        ]
        | [_, Token::Str(name), Token::Sym(b','), value @ ..] => (name, value_of(value, complete)),
        [_, Token::Sym(b'('), Token::Str(name), Token::Sym(b','), ..] => (name, Assigned::Unknown),
        // What follows the name is past the tokens kept.
        [_, Token::Sym(b'('), Token::Str(name)] if !complete => (name, Assigned::Unknown),
        _ => return None,
    };
    Some(Set::new(&name.plain()?, value, Target::Shared))
}

/// Whether `tokens` is a path to a project, to the settings or to extra
/// properties.
fn is_project_path(tokens: &[Token]) -> bool {
    let is_project = |name: &str| matches!(name, "project" | "rootProject" | "settings");
    is_extra_path(tokens)
        || is_path(tokens) && matches!(tokens.last(), Some(Token::Ident(name)) if is_project(name))
}

/// Whether `tokens` is a path to extra properties, such as `ext` or
/// `project.extra`.
fn is_extra_path(tokens: &[Token]) -> bool {
    is_path(tokens) && matches!(tokens.last(), Some(Token::Ident(holder)) if is_extra(holder))
}

/// Whether `tokens` is a dotted path of names, such as `project.ext.x`.
fn is_path(tokens: &[Token]) -> bool {
    tokens.iter().enumerate().all(|(at, token)| match token {
        Token::Ident(_) => at % 2 == 0,
        Token::Sym(b'.') => at % 2 == 1,
        _ => false,
    })
}

/// Whether `holder` names a project's extra properties.
fn is_extra(holder: &str) -> bool {
    matches!(holder, "ext" | "extra")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn groovy(text: &str) -> Script {
        read(text, Dialect::Groovy, |_| true)
    }

    fn kotlin(text: &str) -> Script {
        read(text, Dialect::Kotlin, |_| true)
    }

    /// Each declaration as `scope symbol @line`.
    fn declared(script: &Script) -> Vec<String> {
        script
            .declarations
            .iter()
            .map(|declaration| {
                format!(
                    "{} {} @{}",
                    declaration.scope.as_deref().unwrap_or("-"),
                    declaration.symbol,
                    declaration.line.map_or(0, LineNumber::get)
                )
            })
            .collect()
    }

    /// What `name` is given, as a shared name, a catalog's version or else a
    /// local name: its value, `?` when it is not known.
    fn value<'a>(script: &'a Script, name: &str) -> Option<&'a str> {
        let is_local = |key: &str| {
            key.split_once(':')
                .is_some_and(|(number, local)| local == name && number.parse::<usize>().is_ok())
        };
        let assigned = script
            .shared
            .get(name)
            .or_else(|| script.locals.get(name))
            .or_else(|| {
                let mut locals = script.locals.iter();
                locals.find(|(key, _)| is_local(key)).map(|(_, it)| it)
            })?;
        Some(assigned.value().unwrap_or("?"))
    }

    #[test]
    fn the_call_a_literal_is_given_to_is_its_scope() {
        let script = groovy(
            "dependencies {\n\
             \x20   api \"org.a:a:1\"\n\
             \x20   testImplementation('org.a:b:2') { because 'x:y' }\n\
             \x20   implementation platform('org.a:bom:3')\n\
             \x20   implementation 'org.a:c:1',\n\
             \x20       'org.a:d:1'\n\
             }\n\
             def coordinates = 'org.a:e:1'\n\
             libs = [ e: 'org.a:f:1' ]\n\
             return 'org.a:g:1'\n\
             if (legacy) 'org.a:h:1'\n",
        );
        assert_eq!(
            declared(&script),
            [
                "api org.a:a:1 @2",
                "testImplementation org.a:b:2 @3",
                "because x:y @3",
                "implementation org.a:bom:3 @4",
                "implementation org.a:c:1 @5",
                "implementation org.a:d:1 @6",
                "- org.a:e:1 @8",
                "- org.a:f:1 @9",
                "- org.a:g:1 @10",
                "- org.a:h:1 @11",
            ]
        );
    }

    #[test]
    fn kotlin_calls_and_chained_lines_keep_their_scope() {
        let script = kotlin(
            "dependencies {\n\
             \x20   implementation(\"org.a:a:1\")\n\
             \x20   \"runtimeOnly\"(\"org.a:b:1\")\n\
             \x20   compileOnly(\n\
             \x20       \"org.a:c:1\"\n\
             \x20   )\n\
             \x20   val list = listOf(\"org.a:d:1\")\n\
             \x20   api(\"org.a:e:1\")\n\
             \x20       .because(\"reason\")\n\
             }\n",
        );
        assert_eq!(
            declared(&script),
            [
                "implementation org.a:a:1 @2",
                "runtimeOnly org.a:b:1 @3",
                "compileOnly org.a:c:1 @5",
                "- org.a:d:1 @7",
                "api org.a:e:1 @8",
            ]
        );
    }

    #[test]
    fn map_notation_is_read_in_both_dialects() {
        let script = groovy(
            "dependencies {\n\
             \x20   implementation group: 'org.a', name: 'a', version: '1'\n\
             \x20   implementation(group: 'org.a', name: 'b', version: bVersion)\n\
             \x20   runtimeOnly group: 'org.a', name: 'c', version: versions.c\n\
             \x20   implementation('x:y') { exclude group: 'org.a', module: 'd' }\n\
             }\n",
        );
        assert_eq!(
            declared(&script),
            [
                "implementation org.a:a:1 @2",
                "implementation org.a:b:$bVersion @3",
                "runtimeOnly org.a:c @4",
                "implementation x:y @5",
            ]
        );
        let Form::Map { version, .. } = &script.declarations.get(2).unwrap().form else {
            panic!("a map");
        };
        assert_eq!(version.as_deref(), Some([Part::Expr].as_slice()));

        let script = kotlin(
            "dependencies {\n\
             \x20   implementation(group = \"org.a\", name = \"a\", version = \"1\")\n\
             \x20   implementation(group = \"org.a\",\n\
             \x20       name = \"b\")\n\
             }\n\
             group = \"org.a\"\n\
             version = \"2\"\n",
        );
        assert_eq!(
            declared(&script),
            ["implementation org.a:a:1 @2", "implementation org.a:b @3"]
        );
    }

    #[test]
    fn plain_assignments_are_remembered() {
        let script = groovy(
            "ext {\n\
             \x20   a = '1'\n\
             \x20   b = \"2\"\n\
             }\n\
             ext.c = '3'\n\
             project.ext.d = '4'\n\
             ext['e'] = '5'\n\
             def f = '6'\n\
             String g = '7'\n\
             h = \"x$a\"\n\
             i = a\n\
             j = '1' + '2'\n\
             other.k = '9'\n",
        );
        assert_eq!(value(&script, "a"), Some("1"));
        assert_eq!(value(&script, "b"), Some("2"));
        assert_eq!(value(&script, "c"), Some("3"));
        assert_eq!(value(&script, "d"), Some("4"));
        assert_eq!(value(&script, "e"), Some("5"));
        assert_eq!(value(&script, "f"), Some("6"));
        assert_eq!(value(&script, "g"), Some("7"));
        assert_eq!(value(&script, "h"), Some("?"));
        assert_eq!(value(&script, "i"), Some("?"));
        assert_eq!(value(&script, "j"), Some("?"));
        assert_eq!(value(&script, "k"), Some("9"));

        let script = kotlin(
            "val a = \"1\"\n\
             val b: String = \"2\"\n\
             val c by extra(\"3\")\n\
             val d: String by extra(\"4\")\n\
             extra[\"e\"] = \"5\"\n\
             val f: String by project\n\
             val g = libs.versions.g.get()\n\
             dependencies { implementation(group = \"org.a\", name = \"a\") }\n",
        );
        assert_eq!(value(&script, "a"), Some("1"));
        assert_eq!(value(&script, "b"), Some("2"));
        assert_eq!(value(&script, "c"), Some("3"));
        assert_eq!(value(&script, "d"), Some("4"));
        assert_eq!(value(&script, "e"), Some("5"));
        assert_eq!(value(&script, "f"), None);
        assert_eq!(value(&script, "g"), Some("?"));
        assert_eq!(value(&script, "group"), None);
    }

    #[test]
    fn a_name_given_two_different_things_is_unknown() {
        let script = groovy(
            "def a\n\
             if (legacy) {\n\
             \x20   a = '1.60'\n\
             } else {\n\
             \x20   a = '1.78'\n\
             }\n\
             b = '1'\n\
             b = '1'\n\
             c = versions.c\n\
             c = '1'\n\
             d = '1'\n\
             d = versions.d\n\
             e = '1'\n\
             e = '2'\n\
             e = '1'\n",
        );
        assert_eq!(value(&script, "a"), Some("?"));
        assert_eq!(value(&script, "b"), Some("1"));
        assert_eq!(value(&script, "c"), Some("?"));
        assert_eq!(value(&script, "d"), Some("?"));
        assert_eq!(value(&script, "e"), Some("?"));
    }

    #[test]
    fn statements_end_at_line_ends_semicolons_and_braces() {
        let script = groovy("a = '1'; b = '2'\nc = '3' }\nd =\n  '4'\ne = 'x'\n  .trim()\n");
        assert_eq!(value(&script, "a"), Some("1"));
        assert_eq!(value(&script, "b"), Some("2"));
        assert_eq!(value(&script, "c"), Some("3"));
        assert_eq!(value(&script, "d"), Some("4"));
        assert_eq!(value(&script, "e"), Some("?"));
    }

    #[test]
    fn a_value_past_the_kept_tokens_is_unknown() {
        // Whatever follows the tokens kept may change the value.
        let prefix = "final ".repeat(MAX_STATEMENT_TOKENS - 3);
        let script = groovy(&format!("{prefix}a = '1'\n{prefix}b = '1' + c\n"));
        assert_eq!(value(&script, "a"), Some("1"));
        assert_eq!(value(&script, "b"), Some("?"));

        // A call with a part of it kept, or the name or less.
        let script = groovy(&format!(
            "{}set('a', '1')\nx[y].{}set('b', '1')\n{}set('c', '1')\nset('d')\n",
            "x.".repeat((MAX_STATEMENT_TOKENS - 4) / 2),
            "x.".repeat((MAX_STATEMENT_TOKENS - 8) / 2),
            "x.".repeat((MAX_STATEMENT_TOKENS - 2) / 2),
        ));
        assert_eq!(values(&script, "a b c d"), "? ? - -");
    }

    #[test]
    fn a_name_set_in_a_way_not_followed_is_unknown() {
        let script = groovy(
            "project.ext.set('a', '1')\n\
             ext.set('b', versions.b)\n\
             set('c', '1')\n\
             project.setProperty('d', '1')\n\
             other.set('e', '1')\n\
             def f = '1', g = '2', h\n\
             def (i, j) = ['1', '2']\n\
             def k(x) { }\n\
             rootProject.ext['l'] = '1'\n\
             ext.set('m', '1').toString()\n\
             ext.put('n', '1')\n\
             def o\n\
             f(p, q = '1')\n\
             def r = [s, t = '1']\n\
             ext.set(\"$u\", '1')\n\
             class v { }\n",
        );
        let given: Vec<_> = "abcdefghijklmnopqrstuv"
            .chars()
            .map(|name| value(&script, &name.to_string()).unwrap_or("-"))
            .collect();
        assert_eq!(
            given.join(" "),
            "1 ? 1 1 1 ? ? - ? ? ? 1 ? - - - ? ? - ? - -"
        );

        let script = kotlin(
            "extra.set(\"a\", \"1\")\n\
             project.extra[\"b\"] = \"1\"\n\
             val c by extra { \"1\" }\n\
             val d by lazy { \"1\" }\n\
             val e: String by rootProject.extra\n\
             val f by extra\n\
             val (g, h) = pair\n\
             val i: Map<String, String> = versions\n\
             extra.apply { set(\"j\", \"1\") }\n\
             k by lazy { \"1\" }\n\
             private fun l() = \"1\"\n\
             val m: String? by project\n\
             val n: String? = \"1\"\n\
             val o: String = p.by\n\
             val q = r by s\n",
        );
        let given: Vec<_> = "abcdefghijklmnopq"
            .chars()
            .map(|name| value(&script, &name.to_string()).unwrap_or("-"))
            .collect();
        assert_eq!(given.join(" "), "1 1 ? ? - - ? ? ? 1 - - - 1 ? - ?");
        assert_eq!(value(&script, "fun"), None);

        let script = groovy(
            "ext.set 'a', '1'\n\
             setProperty 'b', c\n\
             (d, e) = ['1', '2']\n\
             (f).g = '1'\n\
             ext.h = ext.i = '1'\n\
             def j = k = l.m = '1'\n\
             n = o(p, q = '1')\n\
             x set('r', '1')\n",
        );
        assert_eq!(
            values(&script, "a b c d e f g h i j k l m n o p q r"),
            "1 ? - ? ? - 1 ? ? ? ? - ? ? - - ? -"
        );
        assert_eq!(shared(&script), "a b d e g h i k m n q");

        // What follows a label is not a typed name.
        let script = groovy("c: d.e = '1'\nother['f'] = '1'\next.'g' = '1'\n");
        assert_eq!(values(&script, "c d e f g"), "- - 1 1 1");
        assert_eq!(script.locals, HashMap::new());
    }

    /// The names of the build that a script sets.
    fn shared(script: &Script) -> String {
        let mut names: Vec<_> = script.shared.keys().cloned().collect();
        names.sort();
        names.join(" ")
    }

    #[test]
    fn groovy_sets_a_name_inside_brackets_too() {
        // In Kotlin, such a name is that of an argument.
        let text = "if ((a = b) != c) { }\n\
                    x && (d += e)\n\
                    y(1, f.g = h, [i = j])\n\
                    (k = l)\n\
                    def m(n = o) { }\n\
                    int p(q = r) { }\n\
                    s(t == u, v[w] = z)\n\
                    ext.putAt('putAt', '1')\n";
        assert_eq!(shared(&groovy(text)), "a d g i k putAt");
        assert_eq!(shared(&kotlin(text)), "g putAt");
        // However much of the statement comes before it.
        let many = "x, ".repeat(MAX_STATEMENT_TOKENS);
        assert_eq!(shared(&groovy(&format!("y({many}a = '1')\n"))), "a");
    }

    /// `names`, each with what the script gives it: `?` when that is not
    /// known, `-` when the script does not set it.
    fn values(script: &Script, names: &str) -> String {
        let values: Vec<_> = names
            .split(' ')
            .map(|name| value(script, name).unwrap_or("-"))
            .collect();
        values.join(" ")
    }

    /// What the version `$v` of the one library of `text` refers to: the
    /// value of a local name, `?` if it is not known, or else `$v`, a name of
    /// the build. `USE` in `text` stands for the library.
    fn version(read: fn(&str) -> Script, text: &str) -> String {
        let script = read(&text.replace("USE", "api(\"a:a:$v\")"));
        let [declaration] = script.declarations.as_slice() else {
            panic!("one library: {text}");
        };
        let Form::Notation(parts) = &declaration.form else {
            panic!("a notation: {text}");
        };
        match parts.last() {
            Some(Part::Var(name)) if name.contains(':') => {
                let value = script.locals.get(name).and_then(Assigned::value);
                value.unwrap_or("?").to_owned()
            }
            Some(Part::Var(name)) => format!("${name}"),
            _ => "?".to_owned(),
        }
    }

    #[test]
    fn a_name_a_function_a_closure_or_a_loop_takes_is_unknown_inside_it() {
        for text in [
            "def f(v) { USE }",
            "def f(String a, v = '1', Map<String, String> b) { USE }",
            "def f(String... v) { USE }",
            "String f(String v) { USE }",
            "private static void f(v) { USE }",
            "File f(String a, v) { USE }",
            "int f(int v) { USE }",
            "def f(v) { x { y { USE } } }",
            "list.each { v -> USE }",
            "list.each { a, v -> USE }",
            "list.each { String v, a -> USE }",
            "list.each { def v, final a -> USE }",
            "def f = { v -> USE }",
            "def v = '1'\nlist.each { v -> USE }",
            "for (v in list) { USE }",
            "for (v in list) USE",
            "for (v in list) if (x) USE",
            "for (String v : list) { USE }",
            "for (int v = 0; v < 3; v++) { USE }",
            "List<String> f(String v) { USE }",
            "String[] f(a, v) { USE }",
            "java.util.Map<String, ?> f(v) { USE }",
            "list.each { List<String> a, v -> USE }",
            "list.each { Integer[] a, v -> USE }",
            "list.each { java.util.List a, v -> USE }",
            "list.each(v -> USE)",
            "list.each(v -> { USE })",
            "list.each((v) -> { USE })",
            "list.each((String v, a) -> { USE })",
            "list.each((v, List<String> a) -> { USE })",
            "list.each(x, (Map<String, String> a, v) -> { USE })",
            "def f = v -> { USE }",
            "def f = (a, v) -> USE",
            "f = (v) -> { x { USE } }",
            "def v = '1'\nlist.each(v -> { USE })",
            "try { } catch (Exception v) { USE }",
            "try { }\ncatch (Exception v) { USE }",
        ] {
            assert_eq!(version(groovy, text), "?", "{text}");
        }
        for text in [
            "fun f(v: String) { USE }",
            "fun f(v: String) = USE",
            "fun f(a: String, vararg v: String) { USE }",
            "fun f(a: String, v: (String) -> Unit = {}) { USE }",
            "private fun Project.f(v: String) { USE }",
            "fun <T> f(v: T) { USE }",
            "val f = fun(v: String) { USE }",
            "list.forEach { v -> USE }",
            "map.forEach { (a, v) -> USE }",
            "map.forEach { v: String, a: String -> USE }",
            "for (v in list) { USE }",
            "for ((a, v) in map) { USE }",
            "val f: (Int) -> Version = { v -> USE }",
            "map.forEach { v: String, a: List<String> -> USE }",
            "list.forEach(fun(v: String) { USE })",
            "try { } catch (v: Exception) { USE }",
        ] {
            let text = format!("val v = \"1\"\n{text}");
            assert_eq!(version(kotlin, &text), "?", "{text}");
        }

        let map = "api group: 'a', name: 'a', version: v";
        for text in [
            format!("for (v in list) {map}\n"),
            format!("for (v in list) {{ {map} }}\n"),
            format!("def f(v) {{ {map} }}\n"),
            format!("list.each {{ v -> {map} }}\ndef v = '1'\n"),
        ] {
            let script = groovy(&text);
            let Form::Map {
                version: Some(parts),
                ..
            } = &script.declarations[0].form
            else {
                panic!("a map: {text}");
            };
            let known = parts.iter().any(|part| match part {
                Part::Text(_) => true,
                Part::Var(name) => script
                    .locals
                    .get(name)
                    .is_none_or(|it| it.value().is_some()),
                Part::Expr => false,
            });
            assert!(!known, "{text}");
        }
    }

    #[test]
    fn a_name_is_taken_only_inside_what_takes_it() {
        // Outside, the name is another, and these take none.
        for text in [
            "def f(v) { }\nUSE",
            "list.each { v -> }\nUSE",
            "for (v in list) { }\nUSE",
            "for (v in list) x()\nUSE",
            "f(v) { USE }",
            "int f(int a, v) { USE }",
            "println f(v)\nUSE",
            "if (v in list) { USE }",
            "x({ def v = '1' }, USE)",
            "implementation platform(v)\nUSE",
            "Utils.configure project(v), { USE }",
            "a B f(v) { USE }",
            "B(x).C f(v) { USE }",
            "try (Reader v = x) { }\nUSE",
            "f(v, b, 'x', a -> { USE })",
            "x v\n[a -> { USE }]",
            "list.each(v -> { })\nUSE",
            "f(v).each(a -> { USE })",
            "f(v)\ng(a -> { USE })",
            "f('v', a -> { USE })",
            "try { } catch (Exception v) { }\nUSE",
        ] {
            assert_eq!(version(groovy, text), "$v", "{text}");
        }
        for text in [
            "f(v)\nUSE",
            "f(v = \"2\")\nUSE",
            "val a = f(b, v = \"2\")\nUSE",
            "fun f(v: String) { }\nUSE",
            "f(fun(v: String) { })\nUSE",
            "val f: (v: String) -> Unit = { USE }",
            "when (x)\n{\nv -> USE\n}",
        ] {
            let text = format!("val v = \"1\"\n{text}");
            assert_eq!(version(kotlin, &text), "1", "{text}");
        }

        // Of more names than the reader keeps, the first are known.
        let names = "a, ".repeat(MAX_STATEMENT_TOKENS / 2);
        let text = format!("list.each {{ v, {names}b -> USE }}");
        assert_eq!(version(groovy, &text), "?");
        let text = format!("list.each {{ {names}v -> USE }}");
        assert_eq!(version(groovy, &text), "$v");

        // A `->` after `=` or in a type starts no statement.
        let script = groovy("a = b -> c = '1'\n");
        assert_eq!(values(&script, "a b c"), "? ? -");
        let script = kotlin("val a: (Int) -> Version = { b -> b }\n");
        assert_eq!(values(&script, "a b Int Version"), "? ? - -");
    }

    #[test]
    fn a_local_name_is_seen_in_its_block_once_it_is_declared() {
        for (text, expected) in [
            ("def v = '1'\nUSE", "1"),
            ("String v = '1'\nUSE", "1"),
            ("def v = '1'\nx { y { USE } }", "1"),
            ("x { def v = '1'\nUSE }", "1"),
            ("def v = '1'\nx { def v = '2'\nUSE }", "2"),
            ("def v = '1'\nx { def v = '2' }\nUSE", "1"),
            // Before it, and outside its block, the name is another.
            ("USE\ndef v = '1'", "$v"),
            ("x { def v = '1' }\nUSE", "$v"),
            ("x { def v = '1' }\ny { USE }", "$v"),
            // A name by itself is the local one, wherever it is set.
            ("def v\nv = '1'\nUSE", "1"),
            ("def v\nif (x) { v = '1' } else { v = '2' }\nUSE", "?"),
            ("def v = '1'\nUSE\nx { v = '2' }", "?"),
            ("x { v = '2' }\ndef v = '1'\nUSE", "1"),
            // On something, it is not.
            ("def v = '1'\next.v = '2'\next.set('v', '2')\nUSE", "1"),
            ("def v\nUSE", "?"),
            ("def v = x\nUSE", "?"),
            // With any type.
            ("Comparable<String> v = '1'\nUSE", "1"),
            ("Map<String, List<String>> v = x\nUSE", "?"),
            ("java.lang.String v = '1'\nUSE", "1"),
            ("String[] v = x\nUSE", "?"),
            ("a.B.c = '1'\na.b v\nUSE", "$v"),
            // Set inside brackets.
            ("def v = '1'\nif ((v = x) != y) { }\nUSE", "?"),
            ("def v = '1'\nif (x.v == y) { }\nUSE", "1"),
            ("def v = '1'\nx(y.v = '2')\nUSE", "1"),
            ("def v = '1'\nx(y, v: '2')\nUSE", "1"),
            // One imported is not known, nor is any other name once all that
            // a class holds is.
            ("import static a.B.v\nUSE", "?"),
            ("import static a.B.c as v\nUSE", "?"),
            ("import static a.B.*\nUSE", "?"),
            ("import static a.B.*\ndef v = '1'\nUSE", "1"),
            ("import static a.B.*\nimport static java.C.*\nUSE", "?"),
            ("import static org.a.B.*\nUSE", "?"),
            ("import static a.b.gradle.C.*\nUSE", "?"),
            ("import static a.gradle.C.*\nUSE", "?"),
            ("import static java.util.A.*\nUSE", "$v"),
            ("import static org.gradle.api.A.*\nUSE", "$v"),
            ("import static java.util.A.v\nUSE", "?"),
            ("import static a.v.c\nUSE", "$v"),
            ("import a.B.*\nUSE", "$v"),
            ("import a.v\nUSE", "$v"),
            ("private static x = '1'\nUSE", "$v"),
            ("def v = '1'\ntry { } catch (Exception e) { USE }", "1"),
        ] {
            assert_eq!(version(groovy, text), expected, "{text}");
        }
        for (text, expected) in [
            ("val v = \"1\"\nUSE", "1"),
            ("val v: String = \"1\"\nUSE", "1"),
            ("val v by lazy { \"1\" }\nUSE", "?"),
            ("val v by x(\"1\")\nUSE", "?"),
            // The value is that of the project, which others may set.
            ("val v by extra(\"1\")\nUSE", "$v"),
            ("val v: String by project\nUSE", "$v"),
            ("x { val v = \"1\" }\nval v: String by project\nUSE", "$v"),
            ("val v = \"1\"\nx { val v: String by project\nUSE }", "$v"),
            ("val v = \"1\"\nx { val v by extra(\"2\")\nUSE }", "$v"),
            ("val v = \"1\"\nx { val v: String by project }\nUSE", "1"),
            ("val Project.v: String get() = \"1\"\nUSE", "?"),
            ("val v: String by rootProject\nUSE", "$v"),
            ("val v: String by settings\nUSE", "$v"),
            ("val v: String by rootProject.extra\nUSE", "$v"),
            // A map, which may hold anything.
            ("val v: String by x\nUSE", "?"),
            ("val v: String by project.x\nUSE", "?"),
            ("val v: String = x by project\nUSE", "?"),
            ("val v = x by project\nUSE", "?"),
            // With no declaration, it is none of the build's names.
            ("USE", "?"),
            ("USE\nval v = \"1\"", "?"),
            ("extra[\"v\"] = \"1\"\nUSE", "?"),
            ("x { val v: String by project }\nUSE", "?"),
        ] {
            assert_eq!(version(kotlin, text), expected, "{text}");
        }

        // What a `+` joins on, and a map, are looked up the same way.
        let local = Part::Var(local_key(LocalNumber(0), "v"));
        let script =
            groovy("def v = '1'\napi 'a:a:' + \"$v\"\napi group: 'a', name: 'a', version: v\n");
        let [joined, map] = script.declarations.as_slice() else {
            panic!("two libraries");
        };
        assert!(matches!(&joined.form, Form::Notation(parts) if parts.last() == Some(&local)));
        assert!(
            matches!(&map.form, Form::Map { version: Some(parts), .. } if *parts == [local.clone()])
        );
    }

    #[test]
    fn a_function_may_not_see_the_local_names_around_it() {
        // A Groovy method sees a local name of the script only if it is a
        // `@Field`, and a `buildscript` block, which runs first, sees none.
        for (text, expected) in [
            ("def v = '1'\ndef f() { USE }", "?"),
            ("def v = '1'\nString f(a) { x { USE } }", "?"),
            ("def v = '1'\nList f() { USE }", "?"),
            ("@Field def v = '1'\ndef f() { v = '2' }\nUSE", "?"),
            ("def f() { USE }\ndef v = '1'", "$v"),
            ("def f() { def v = '1'\nx { USE } }", "1"),
            ("def v = '1'\ndef f() { }\nx { USE }", "1"),
            ("def v = '1'\ndef f = { USE }", "1"),
            ("def v = '1'\ntask f(type: Copy) { USE }", "1"),
            ("def v = '1'\nbuildscript { x { USE } }", "?"),
            ("buildscript { USE }\ndef v = '1'", "$v"),
            ("buildscript { def v = '1'\nx { USE } }", "1"),
            ("def v = '1'\nbuildscript { }\nx { USE }", "1"),
            ("def v = '1'\nallprojects { buildscript { USE } }", "1"),
        ] {
            assert_eq!(version(groovy, text), expected, "{text}");
        }
        // A Kotlin function sees those of the file, after it too.
        for (text, expected) in [
            ("val v = \"1\"\nfun f() { USE }", "1"),
            ("fun f() { USE }\nval v = \"1\"", "1"),
            ("fun f() = USE\nval v = \"1\"", "1"),
            ("fun f() { x { USE } }\nval v = y", "?"),
            (
                "fun f() { val v: String by project\nUSE }\nval v = \"1\"",
                "$v",
            ),
            ("fun f() { USE }\nval v: String by project", "$v"),
            ("x { val v = \"1\" }\nfun f() { USE }\nval v = \"2\"", "2"),
            ("fun f() { val v = \"2\"\nUSE }\nval v = \"1\"", "2"),
            ("fun f(v: String) { USE }\nval v = \"1\"", "?"),
            ("fun f() { USE }\nx { val v = \"1\" }", "?"),
            ("fun f() { }\nbuildscript { USE }\nval v = \"1\"", "?"),
            ("val v = \"1\"\nbuildscript { USE }", "?"),
        ] {
            assert_eq!(version(kotlin, text), expected, "{text}");
        }
        // What a method sets may be a name of the build instead.
        let script = groovy("def v = '1'\ndef f() { v = '2' }\nx { v = '3' }\n");
        let shared = script.shared.get("v").and_then(Assigned::value);
        assert_eq!(shared, Some("2"));
        let script =
            kotlin("fun f() { api(group = \"a\", name = \"a\", version = v) }\nval v = \"1\"\n");
        let local = Part::Var(local_key(LocalNumber(0), "v"));
        assert!(matches!(
            &script.declarations[0].form,
            Form::Map { version: Some(parts), .. } if *parts == [local]
        ));
    }

    #[test]
    fn a_class_sees_only_its_own_names() {
        // One from outside may be hidden by another that the class declares
        // further down.
        for (text, expected) in [
            ("class X { def v = '1'\ndef x = USE }", "1"),
            ("class X { def f() { USE }\ndef v = '1' }", "?"),
            ("class X { X(String v) { USE } }", "?"),
            ("def v = '1'\nclass X { def x = USE }", "?"),
            ("abstract class X { class Y { } \n x { USE } }", "?"),
            ("enum X { A\ndef f() { USE } }", "?"),
            ("class X { }\nUSE", "$v"),
            ("x(X.class) { USE }", "$v"),
            ("x y.class { USE }", "$v"),
            ("x y.class as Z, { USE }", "$v"),
        ] {
            assert_eq!(version(groovy, text), expected, "{text}");
        }
        for (text, expected) in [
            ("object X { val v = \"1\"\nval x = USE }", "1"),
            (
                "class X { fun f() = USE\nval v = \"2\" }\nval v = \"1\"",
                "?",
            ),
            ("val v = \"1\"\nclass X { fun f() = USE }", "?"),
            ("val v = \"1\"\nobject X { val x = USE }", "?"),
            ("val v = \"1\"\nx(X::class) { USE }", "1"),
        ] {
            assert_eq!(version(kotlin, text), expected, "{text}");
        }
    }

    #[test]
    fn the_statement_after_the_names_a_closure_takes_keeps_its_scope() {
        let script = groovy(
            "versions.each { name, version ->\n\
             \x20   implementation \"org.a:$name:$version\"\n\
             }\n\
             versions.each { version -> api \"org.a:b:$version\" }\n\
             versions.each { def version -> api \"org.a:c:$version\" }\n",
        );
        assert_eq!(
            declared(&script),
            [
                "implementation org.a:$name:$version @2",
                "api org.a:b:$version @4",
                "api org.a:c:$version @5"
            ]
        );
    }

    #[test]
    fn what_a_statement_sets_under_a_condition_counts_like_any_other() {
        let script = groovy(
            "if (x) a = '1'\n\
             if (x) b = '1'\n\
             else b = '1'\n\
             if (x)\n\
             \x20   c = '1'\n\
             while (x) d = '1'\n\
             for (y in list) e = '1'\n\
             if (x) { f = '1' }\n\
             if (x) { g = '1' } else h = '1'\n\
             switch (x) { case 1: i = '1'; break; default: j = '1' }\n\
             if (x) implementation 'org.a:a:1' else api 'org.a:b:1'\n\
             if (x) return\n\
             k = '1'\n\
             if (x) ;\n\
             l = '1'\n\
             return m = '1'\n\
             if (list.any { it }) n = '1'\n\
             when { o -> p = '1' }\n",
        );
        assert_eq!(
            values(&script, "a b c d e f g h i j k l m n o p x"),
            "1 1 1 1 1 1 1 1 1 1 1 1 ? 1 ? 1 -"
        );
        assert_eq!(
            declared(&script),
            ["implementation org.a:a:1 @11", "api org.a:b:1 @11"]
        );

        let script = kotlin(
            "if (x) a = \"1\"\n\
             when (x) {\n\
             \x20   1 -> b = \"1\"\n\
             \x20   else -> c = \"1\"\n\
             }\n\
             when {\n\
             \x20   x -> d = \"1\"\n\
             \x20   y -> { e = \"1\" }\n\
             }\n\
             val f = if (x) \"1\" else \"2\"\n\
             if (x) g = \"1\" else g = \"1\"\n\
             h = \"1\"\n\
             list.forEach { i -> j = \"1\" }\n\
             when (x)\n\
             {\n\
             \x20   1 -> k = \"1\"\n\
             }\n\
             api(if (x) \"org.a:a:1\" else \"org.a:b:1\")\n",
        );
        assert_eq!(
            values(&script, "a b c d e f g h i j k x y"),
            "1 1 1 1 1 ? 1 1 ? 1 1 - -"
        );
        assert_eq!(
            declared(&script),
            ["api org.a:a:1 @18", "api org.a:b:1 @18"]
        );
    }

    #[test]
    fn an_annotation_before_a_statement_is_skipped() {
        let script = groovy(
            "@Field String a = '1'\n\
             @Field def b = '1'\n\
             @groovy.transform.Field String c = '1'\n\
             @Grab('org.a:a:1')\n\
             @Grab(group = 'org.a', module = ('b'), version = '1')\n\
             @Lazy(soft = (true)) String d = '1'\n\
             @Field\n\
             String e = '1'\n\
             dependencies { @Marked implementation 'org.a:c:1' }\n\
             f = g.@h\n\
             i = '1'\n",
        );
        assert_eq!(values(&script, "a b c d e f g h i"), "1 1 1 1 1 ? - - 1");
        assert_eq!(
            declared(&script),
            ["- org.a:a:1 @4", "implementation org.a:c:1 @9"]
        );

        let script = kotlin(
            "@Suppress(\"unused\") val a = \"1\"\n\
             @file:Suppress(\"unused\")\n\
             @get:Input val b = \"1\"\n\
             @Suppress(\"a\", \"b\")\n\
             val c = \"1\"\n\
             @Open(\n\
             val d = \"1\"\n\
             }\n\
             val e = \"1\"\n\
             @Open( ; val f = \"1\"\n\
             @Open( { val g = \"1\" }\n",
        );
        // A parenthesis left open ends at a brace or a `;`.
        assert_eq!(values(&script, "a b c d e f g"), "1 1 1 - 1 1 1");
    }

    #[test]
    fn kotlin_reads_a_group_with_no_key_and_a_name_by_key() {
        let script = kotlin(
            "dependencies {\n\
             \x20   implementation(\"org.a\", name = \"a\", version = \"1\")\n\
             \x20   api(\"org.a\", name = \"b\")\n\
             \x20   api(\"org.a\", version = \"1\", name = \"c\")\n\
             \x20   api(\"org.$a\", name = \"d\")\n\
             \x20   api(group, name = \"e\")\n\
             \x20   api(\"org.a\", name = f)\n\
             \x20   api(\"org.a\", \"g\", name = \"h\")\n\
             \x20   api(\"org.a\") { exclude(\"org.a\", module = \"i\") }\n\
             \x20   exclude(\"org.a\", name = \"j\")\n\
             }\n",
        );
        assert_eq!(
            declared(&script),
            [
                "implementation org.a:a:1 @2",
                "api org.a:b @3",
                "api org.a:c:1 @4",
                "api org.a:h @8",
            ]
        );
    }

    #[test]
    fn an_operator_that_changes_a_name_makes_it_unknown() {
        let script = groovy(
            "a = '1'\n\
             a += '.1'\n\
             ext.b = '1'\n\
             ext.b <<= 'x'\n\
             c = '1'\n\
             c == '2'\n\
             d ?= '1'\n\
             ext['e'] += '1'\n\
             f +=\n\
             \x20   g = '1'\n\
             h = '1'\n\
             \x20   += 'x'\n",
        );
        assert_eq!(value(&script, "a"), Some("?"));
        assert_eq!(value(&script, "b"), Some("?"));
        assert_eq!(value(&script, "c"), Some("1"));
        assert_eq!(value(&script, "d"), Some("?"));
        assert_eq!(value(&script, "e"), Some("?"));
        assert_eq!(value(&script, "f"), Some("?"));
        assert_eq!(value(&script, "g"), Some("?"));
        assert_eq!(value(&script, "h"), Some("?"));
    }

    #[test]
    fn the_type_of_a_declaration_is_no_scope() {
        let script = groovy(
            "String a = 'org.a:a:1'\n\
             Map libs = [b: 'org.a:b:1']\n\
             List more += 'org.a:c:1'\n\
             Integer d = '5'\n\
             implementation platform('org.a:e:1')\n",
        );
        assert_eq!(
            declared(&script),
            [
                "- org.a:a:1 @1",
                "- org.a:b:1 @2",
                "- org.a:c:1 @3",
                "implementation org.a:e:1 @5",
            ]
        );
        assert_eq!(value(&script, "a"), Some("org.a:a:1"));
        assert_eq!(value(&script, "libs"), Some("?"));
        assert_eq!(value(&script, "more"), Some("?"));
        assert_eq!(value(&script, "d"), Some("5"));
    }

    #[test]
    fn kotlin_reads_a_group_a_name_and_a_version_with_no_keys() {
        let text = "val cVersion = \"1\"; dependencies {\n\
             \x20   implementation(\"org.a\", \"a\", \"1\")\n\
             \x20   api(\"org.a\", \"b\")\n\
             \x20   runtimeOnly(\"org.a\", \"c\", cVersion)\n\
             \x20   compileOnly(\"org.a\", \"d\", libs.versions.d.get())\n\
             \x20   implementation(\"org.a\", \"e\", version = \"2\")\n\
             \x20   implementation(\"org.a\", \"f\", \"1\", \"conf\", \"cls\")\n\
             \x20   \"testImplementation\"(\"org.a\", \"g\", \"1\")\n\
             \x20   implementation(\"org.a:h:1\") { exclude(\"org.a\", \"x\") }\n\
             \x20   implementation(\"org.$a\", \"i\", \"1\")\n\
             \x20   implementation(\"org.a\", name, \"1\")\n\
             \x20   implementation(\"org.a\", \"j\" + suffix, \"1\")\n\
             \x20   implementation(\"org.a:k\", \"l\")\n\
             \x20   implementation(\"org.a\", \"m:n\")\n\
             \x20   implementation(\n\
             \x20       \"org.a\",\n\
             \x20       \"o\",\n\
             \x20       \"1\",\n\
             \x20   )\n\
             \x20   implementation(\"org.a\", \"p-$q\", \"$r\")\n\
             \x20   implementation(\"org.a\")\n\
             \x20   implementation(\"\", \"s\")\n\
             \x20   implementation(listOf(\"org.a\", \"t\"), \"u\")\n\
             }\n";
        let script = kotlin(text);
        assert_eq!(
            declared(&script),
            [
                "implementation org.a:a:1 @2",
                "api org.a:b @3",
                "runtimeOnly org.a:c:$cVersion @4",
                "compileOnly org.a:d @5",
                "implementation org.a:e:2 @6",
                "implementation org.a:f:1 @7",
                "testImplementation org.a:g:1 @8",
                "implementation org.a:h:1 @9",
                "implementation org.a:k @13",
                "implementation m:n @14",
                "implementation org.a:o:1 @16",
                "implementation org.a:p-$q:$r @20",
            ]
        );
        let versions: Vec<_> = script
            .declarations
            .iter()
            .filter_map(|declaration| match &declaration.form {
                Form::Map { version, .. } => Some(version.clone()),
                Form::Notation(_) => None,
            })
            .collect();
        assert_eq!(
            versions.get(..5),
            Some(
                [
                    Some(vec![Part::Text("1".to_owned())]),
                    None,
                    Some(vec![Part::Var(local_key(LocalNumber(0), "cVersion"))]),
                    Some(vec![Part::Expr]),
                    Some(vec![Part::Text("2".to_owned())]),
                ]
                .as_slice()
            )
        );

        // Groovy takes each string as coordinates of its own.
        assert_eq!(
            declared(&groovy(text)),
            [
                "implementation org.a:h:1 @9",
                "implementation org.a:k @13",
                "implementation m:n @14",
            ]
        );

        let script = read(
            "dependencies {\nimplementation(\"org.a\", \"a\")\nimplementation(\"org.b\", \"b\")\n}\n",
            Dialect::Kotlin,
            |group| group == "org.a",
        );
        assert_eq!(declared(&script), ["implementation org.a:a @2"]);
    }

    #[test]
    fn kotlin_reads_coordinates_with_no_keys_only_where_a_dependency_is_declared() {
        let script = kotlin(
            "relocate(\"org.a\", \"a1\")\n\
             val groups = listOf(\"org.a\", \"a2\")\n\
             repositories { content { excludeModule(\"org.a\", \"a3\") } }\n\
             val made = dependencies.create(\"org.a\", \"b1\")\n\
             dependencies {\n\
             \x20   listOf(\"org.a\", \"a4\").forEach { api(\"org.a\", \"b2\") }\n\
             \x20   val list = other(\"org.a\", \"a5\")\n\
             \x20   api(create(\"org.a\", \"b3\"))\n\
             \x20   if (x) { api(\"org.a\", \"b4\") } else { api(\"org.a\", \"b5\") }\n\
             \x20   if (x) api(\"org.a\", \"b6\")\n\
             \x20   for (y in z) { api(\"org.a\", \"b7\") }\n\
             \x20   when (x) { 1 -> api(\"org.a\", \"b8\") }\n\
             \x20   when { x -> { api(\"org.a\", \"b9\") } }\n\
             \x20   constraints { api(\"org.a\", \"c1\") }\n\
             \x20   components { all { addCapability(\"org.a\", \"a6\") } }\n\
             \x20   api(\"org.a\", \"c2\")\n\
             }\n\
             kotlin { sourceSets { commonMain.dependencies { api(\"org.a\", \"c3\") } } }\n\
             list.forEach { relocate(\"org.a\", \"a7\") }\n\
             constraints { relocate(\"org.a\", \"a8\") }\n\
             if (x) { relocate(\"org.a\", \"a9\") }\n",
        );
        let names: Vec<_> = script
            .declarations
            .iter()
            .filter_map(|declaration| declaration.symbol.strip_prefix("org.a:"))
            .collect();
        assert_eq!(names.join(" "), "b1 b2 b3 b4 b5 b6 b7 b8 b9 c1 c2 c3");
    }

    #[test]
    fn kotlin_reads_module_with_no_keys_where_dependencies_are_declared() {
        let script = kotlin(
            "dependencies {\n\
             \x20   api(module(\"org.a\", \"a\", \"1\"))\n\
             \x20   api(platform(module(\"org.a\", \"b\")))\n\
             \x20   components { all { x(module(\"org.a\", \"c\")) } }\n\
             \x20   exclude(module(\"org.a\", \"d\"))\n\
             }\n\
             x(module(\"org.a\", \"e\"))\n",
        );
        assert_eq!(declared(&script), ["api org.a:a:1 @2", "api org.a:b @3"]);
    }

    #[test]
    fn a_map_may_have_strings_for_keys() {
        let script = groovy(
            "api 'group': 'org.a', \"name\": 'a', 'version': '1'\n\
             api(['name': 'b', 'group': 'org.a', 'version': v])\n\
             api 'group', 'org.a', 'name', 'c'\n\
             api \"${x}group\": 'org.a', 'name': 'd'\n\
             api x ? 'group' : 'org.a', 'name': 'f'\n\
             exclude 'group': 'org.a', 'name': 'e'\n",
        );
        assert_eq!(declared(&script), ["api org.a:a:1 @1", "api org.a:b:$v @2"]);

        let script = kotlin(
            "dependencies {\n\
             \x20   api(mapOf(\"group\" to \"org.a\", \"name\" to \"a\", \"version\" to \"1\"))\n\
             \x20   api(mapOf(\"group\" to \"org.a\", \"name\" to \"b\", \"version\" to v))\n\
             \x20   api(mapOf(\"group\" to \"org.a\", \"module\" to \"c\"))\n\
             \x20   api(mapOf(\"group\" of \"org.a\", \"name\" of \"d\"))\n\
             }\n",
        );
        assert_eq!(declared(&script), ["api org.a:a:1 @2", "api org.a:b:$v @3"]);
    }

    #[test]
    fn a_library_a_settings_script_adds_to_a_catalog_is_read() {
        let text = "version('v', '1')\n\
                    library('x', 'org.a', 'a').version('2')\n\
                    library('x', 'org.a', 'b').versionRef('v')\n\
                    library('x', 'org.a', 'c')\n\
                    \x20   .versionRef('v')\n\
                    library('x', 'org.a', 'd').withoutVersion()\n\
                    library('x', 'org.a', 'e').version('2' + y)\n\
                    library('x', 'org.a', 'f').other('2')\n\
                    library('x', 'org.a', 'g')\n\
                    library('x', 'org.b', 'h')\n\
                    other('x', 'org.a', 'i')\n\
                    library('x', 'org.a')\n\
                    library('x', 'org.a:j:1')\n\
                    library('x', 'org.a', 'k').version('2').y()\n";
        for (text, dialect) in [
            (text.to_owned(), Dialect::Groovy),
            (text.replace('\'', "\""), Dialect::Kotlin),
        ] {
            let script = read(&text, dialect, |group| group == "org.a");
            assert_eq!(
                declared(&script),
                [
                    "- org.a:a:2 @2",
                    "- org.a:b @3",
                    "- org.a:c @4",
                    "- org.a:d @6",
                    "- org.a:e @7",
                    "- org.a:f @8",
                    "- org.a:g @9",
                    "- org.a:j:1 @13",
                    "- org.a:k @14",
                ]
            );
            let versions: Vec<_> = script
                .declarations
                .iter()
                .filter_map(|declaration| match &declaration.form {
                    Form::Map { version, .. } => Some(version.as_deref()),
                    Form::Notation(_) => None,
                })
                .collect();
            let written = [Part::Text("2".to_owned())];
            let named = [Part::Var("version:v".to_owned())];
            assert_eq!(
                versions,
                [
                    Some(written.as_slice()),
                    Some(named.as_slice()),
                    Some(named.as_slice()),
                    None,
                    None,
                    None,
                    None,
                    None,
                ]
            );
            assert_eq!(value(&script, "version:v"), Some("1"));
        }

        // Groovy needs no parentheses.
        let script = groovy("version 'v', '1'\nlibrary 'x', 'org.a', 'a'\nversion 'w', y\n");
        assert_eq!(declared(&script), ["- org.a:a @2"]);
        assert_eq!(values(&script, "version:v version:w"), "1 ?");

        // One given in a block is not known.
        let text =
            "version(\"v\") { strictly(\"1\") }\nversion(\"w\")\nversion(x) { }\ny(\"z\") { }\n";
        for script in [groovy(text), kotlin(text)] {
            assert_eq!(values(&script, "version:v version:w version:z"), "? - -");
            assert_eq!(script.locals.len(), 1);
        }

        // `-`, `_` and `.` are one in an alias.
        let script = groovy("version 'a-b', '1'\nversion 'a_c', '1'\nversion 'a.c', '2'\n");
        assert_eq!(values(&script, "version:a.b version:a.c"), "1 ?");

        // Nothing else sets a catalog's version.
        let script = groovy("ext['version:v'] = '1'\next.set('version:w', '1')\next['x'] = '1'\n");
        assert_eq!(script.locals, HashMap::new());
        assert_eq!(script.shared.len(), 1);
    }

    #[test]
    fn a_name_is_shared_unless_it_is_local() {
        let script = groovy(
            "ext { a = '1' }\n\
             ext.b = '1'\n\
             ext['c'] = '1'\n\
             ext.set('d', '1')\n\
             version = '1'\n\
             e += '1'\n\
             return f = '1'\n\
             setProperty('g', '1')\n\
             def l1 = '1', l2 = '1'\n\
             String l3 = '1'\n\
             Integer l4 = '1'\n\
             List l5 += '1'\n\
             final l6 = '1'\n\
             def l7(l8) { }\n\
             list.each { l9 -> }\n\
             for (l10 in list) { }\n\
             version('l11', '1')\n\
             version 'l12', '1'\n\
             def (l13, l14) = list\n",
        );
        assert_eq!(shared(&script), "a b c d e f g version");
        assert_eq!(values(&script, "l3 l4 l6"), "1 1 1");

        let script = kotlin(
            "extra[\"a\"] = \"1\"\n\
             val b by extra(\"1\")\n\
             val c: String by extra { \"1\" }\n\
             val d by project.extra(\"1\")\n\
             val both = \"1\"\n\
             extra[\"both\"] = \"1\"\n\
             val l1 = \"1\"\n\
             val l2: String = \"1\"\n\
             val l3 by lazy { extra(\"1\") }\n\
             fun l4(l5: String) = \"1\"\n\
             val l6 = extra(\"1\")\n",
        );
        assert_eq!(shared(&script), "a b both c d");
        assert_eq!(value(&script, "both"), Some("1"));
    }

    /// The projects that the one library of `text` is for.
    fn projects(read: fn(&str) -> Script, text: &str) -> Projects {
        let script = read(text);
        let [declaration] = script.declarations.as_slice() else {
            panic!("one library: {text}");
        };
        declaration.projects
    }

    #[test]
    fn coordinates_are_for_the_projects_their_block_is_for() {
        for (text, expected) in [
            // Outside any block for others.
            ("api 'a:a:1'", Projects::Own),
            ("ext.libs = [a: 'a:a:1']", Projects::Own),
            ("def a = [group: 'a', name: 'a']", Projects::Own),
            ("ext { libs = [a: 'a:a:1'] }", Projects::Own),
            ("dependencies { api 'a:a:1' }", Projects::Own),
            ("dependencies { api group: 'a', name: 'a' }", Projects::Own),
            ("dependencies { api(group: 'a', name: 'a') }", Projects::Own),
            ("dependencies { api(x) { y 'a:a:1' } }", Projects::Own),
            ("dependencies { api project('x'), 'a:a:1' }", Projects::Own),
            ("if (x) { dependencies { api 'a:a:1' } }", Projects::Own),
            ("if (x) api 'a:a:1'", Projects::Own),
            ("configurations.all { force 'a:a:1' }", Projects::Own),
            ("buildscript { dependencies { x 'a:a:1' } }", Projects::Own),
            // In a block for others, or one that may be.
            ("subprojects { api 'a:a:1' }", Projects::Others),
            (
                "allprojects { api group: 'a', name: 'a' }",
                Projects::Others,
            ),
            (
                "allprojects { api(group: 'a', name: 'a') }",
                Projects::Others,
            ),
            ("subprojects { x { y { api 'a:a:1' } } }", Projects::Others),
            ("subprojects { p -> api 'a:a:1' }", Projects::Others),
            ("subprojects.each { api 'a:a:1' }", Projects::Others),
            ("if (x) { subprojects { api 'a:a:1' } }", Projects::Others),
            (
                "subprojects { allprojects { api 'a:a:1' } }",
                Projects::Others,
            ),
            ("rootProject.allprojects { api 'a:a:1' }", Projects::Others),
            ("project('x') { api 'a:a:1' }", Projects::Others),
            (
                "project('x') { subprojects { api 'a:a:1' } }",
                Projects::Others,
            ),
            (
                "subprojects { project('x') { api 'a:a:1' } }",
                Projects::Others,
            ),
            (
                "configure(x) { dependencies { api 'a:a:1' } }",
                Projects::Others,
            ),
            (
                "configure x, { api group: 'a', name: 'a' }",
                Projects::Others,
            ),
            (
                "dependencies { configure(x) { api 'a:a:1' } }",
                Projects::Others,
            ),
            (
                "project('x').dependencies { api 'a:a:1' }",
                Projects::Others,
            ),
            (
                "project('x').dependencies.add('api', 'a:a:1')",
                Projects::Others,
            ),
            ("project('x').y(group: 'a', name: 'a')", Projects::Others),
            ("x(subprojects, 'a:a:1')", Projects::Others),
            ("for (p in subprojects) { p.x 'a:a:1' }", Projects::Others),
            ("for (p in subprojects) p.x 'a:a:1'", Projects::Others),
            (
                "for (p in subprojects) if (y) p.x 'a:a:1'",
                Projects::Others,
            ),
            ("for (p in subprojects) { }\nx 'a:a:1'", Projects::Own),
            ("for (p in list) { api 'a:a:1' }", Projects::Own),
            ("x { api 'a:a:1' }", Projects::Others),
            ("def x = { api 'a:a:1' }", Projects::Others),
            ("def x() { api 'a:a:1' }", Projects::Others),
            ("ext.x = { api 'a:a:1' }", Projects::Others),
            ("ext { x = { api 'a:a:1' } }", Projects::Others),
            ("subprojects { x += { api 'a:a:1' } }", Projects::Others),
        ] {
            for script in [
                format!("{text}\nallprojects {{ }}\n"),
                format!("allprojects {{ }}\n{text}\n"),
            ] {
                assert_eq!(projects(groovy, &script), expected, "{script}");
            }
        }
        for (text, expected) in [
            ("extra.apply { set(\"a\", \"a:a:1\") }", Projects::Own),
            ("dependencies { api(\"a\", \"a\", \"1\") }", Projects::Own),
            (
                "dependencyResolutionManagement { x { library(\"a\", \"a\", \"a\") } }",
                Projects::Own,
            ),
            ("fun Project.x() { api(\"a:a:1\") }", Projects::Others),
        ] {
            let script = format!("project(\"x\").projectDir = y\n{text}\n");
            assert_eq!(projects(kotlin, &script), expected, "{script}");
        }
        // With no block for others, all are the script's own.
        for text in ["x { api 'a:a:1' }", "def x = { api 'a:a:1' }"] {
            assert_eq!(projects(groovy, text), Projects::Own, "{text}");
        }
    }

    #[test]
    fn a_script_may_configure_other_projects() {
        for text in [
            "subprojects { }",
            "allprojects { }",
            "rootProject.subprojects { }",
            "configure(web) { }",
            "configure web, { }",
            "x()\nproject(':app') { }",
        ] {
            assert!(groovy(text).configures, "{text}");
        }
        for text in [
            "dependencies { api project(':app') }",
            "[project(':app')].each { }",
            "project.ext.a = '1'",
            "project = x",
        ] {
            assert!(!groovy(text).configures, "{text}");
        }
        assert!(!kotlin("configure<JavaPluginExtension> { }").configures);
    }

    #[test]
    fn a_groovy_statement_goes_on_after_a_backslash() {
        let script = groovy(
            "def v = \\\n\
             \x20   '1'\n\
             api group: 'org.a', \\\n\
             \x20   name: 'a', \\\n\
             \x20   version: '1'\n\
             api \\\n\
             \x20   'org.a:b:1',\n\
             \x20   'org.a:c:' \\\n\
             \x20   + '2'\n",
        );
        assert_eq!(
            declared(&script),
            ["api org.a:a:1 @3", "api org.a:b:1 @7", "api org.a:c:2 @8"]
        );
        assert_eq!(value(&script, "v"), Some("1"));
    }

    #[test]
    fn what_is_given_to_exclude_is_no_declaration() {
        let script = groovy(
            "shadowJar { dependencies {\n\
             \x20   exclude(dependency('org.a:a:1'))\n\
             \x20   exclude dependency('org.a:b:1')\n\
             \x20   exclude 'org.a:c:1'\n\
             \x20   it.exclude(dependency('org.a:d:1'))\n\
             \x20   exclude(dependency(group: 'org.a', name: 'e'))\n\
             \x20   exclude group: 'org.a', name: 'f'\n\
             \x20   it.exclude(group: 'org.a', name: 'g')\n\
             \x20   it.exclude([group: 'org.a', name: 'h'])\n\
             \x20   include(dependency('org.a:i:1'))\n\
             } }\n\
             api('org.a:j:1') { exclude group: 'org.a' }\n\
             api 'org.a:k:1'\n\
             it.exclude(x { api 'org.a:l:1' })\n",
        );
        assert_eq!(
            declared(&script),
            [
                "include org.a:i:1 @10",
                "api org.a:j:1 @12",
                "api org.a:k:1 @13",
                "api org.a:l:1 @14",
            ]
        );
    }

    #[test]
    fn a_capability_is_no_declaration() {
        let script = groovy(
            "configurations.all {\n\
             \x20   resolutionStrategy.capabilitiesResolution.withCapability('org.a:a') {\n\
             \x20       select('org.a:b:0')\n\
             \x20   }\n\
             \x20   withCapability 'org.a:c', { select 'org.a:d:0' }\n\
             }\n\
             api('org.a:e:1') {\n\
             \x20   capabilities { requireCapability('org.a:f:1') }\n\
             \x20   capabilities { requireCapabilities('org.a:g:1', 'org.a:h:1') }\n\
             }\n\
             x.outgoing.capability('org.a:i:1')\n\
             api 'org.a:j:1'\n\
             selected 'org.a:k:1'\n",
        );
        assert_eq!(
            declared(&script),
            [
                "api org.a:e:1 @7",
                "api org.a:j:1 @12",
                "selected org.a:k:1 @13"
            ]
        );
    }

    #[test]
    fn a_dependency_set_is_no_declaration() {
        let text = "dependencyManagement { dependencies {\n\
                    \x20   dependencySet('org.a:1') {\n\
                    \x20       entry('a')\n\
                    \x20       entry('b') { exclude('org.a:c') }\n\
                    \x20   }\n\
                    \x20   dependency('org.a:d:1')\n\
                    } }\n";
        assert_eq!(declared(&groovy(text)), ["dependency org.a:d:1 @6"]);
        let script = kotlin(&text.replace('\'', "\""));
        assert_eq!(declared(&script), ["dependency org.a:d:1 @6"]);
    }

    #[test]
    fn a_call_that_changes_coordinates_leaves_no_version() {
        let changing = |script: &Script| {
            let declarations = script.declarations.iter();
            let changing = declarations.filter(|declaration| declaration.version_changes);
            let symbols: Vec<_> = changing.map(|found| found.symbol.as_str()).collect();
            symbols.join(" ")
        };
        let script = groovy(
            "api 'org.a:a:V'.replace('V', v)\n\
             api('org.a:b:1'.replaceAll('1', v))\n\
             api 'org.a:c:' + 'V'.replace('V', v), 'org.a:d:1'\n\
             api('org.a:e:V'\n\
             \x20   .replace('V', v))\n\
             api 'org.a:f:1'.toString()\n\
             api 'org.a:g:1'.toString().length()\n\
             api 'org.a:h:1', x.replace('V', v)\n\
             api('org.a:i:1').replace('V', v)\n\
             api 'org.a:j:1' replace('V', v)\n\
             api 'org.a:k:1' + x.replace('V', v)\n",
        );
        assert_eq!(changing(&script), "org.a:a:V org.a:b:1 org.a:c:V org.a:e:V");
        assert_eq!(script.declarations.len(), 11);
        let script = kotlin("api(\"org.a:a:%s\".format(v))\napi(\"org.a:b:1\".let { it })\n");
        assert_eq!(changing(&script), "org.a:a:%s");
        assert_eq!(script.declarations.len(), 2);
    }

    #[test]
    fn an_operator_that_ends_a_line_may_end_its_statement() {
        let script = groovy(
            "import java.util.*\n\
             \n\
             ext.a = '1'\n\
             import static java.lang.Math.*\n\
             b = '1'\n\
             count++\n\
             c = '1'\n\
             count--\n\
             d = '1'\n\
             List<String> list\n\
             e = '1'\n\
             f = x ?\n\
             \x20   '1' : '2'\n\
             g = '1' +\n\
             \x20   h\n\
             i = '1' -\n\
             \x20   j\n\
             api x +\n\
             \x20   'org.a:a:1'\n\
             api x -\n\
             \x20   'org.a:b:1'\n\
             api x *\n\
             \x20   'org.a:c:1'\n\
             api x &&\n\
             \x20   'org.a:d:1'\n",
        );
        assert_eq!(values(&script, "a b c d e f g i"), "1 1 1 1 1 ? ? ?");
        assert_eq!(
            declared(&script),
            [
                "api org.a:a:1 @19",
                "api org.a:b:1 @21",
                "api org.a:c:1 @23",
                "api org.a:d:1 @25"
            ]
        );

        let script = kotlin(
            "import java.util.*\n\
             val a = \"1\"\n\
             val home = env(\"HOME\")!!\n\
             val b = \"1\"\n\
             lateinit var list: List<String>\n\
             val c = \"1\"\n\
             var name: String?\n\
             val d = \"1\"\n\
             val e: String\n\
             \x20   = \"1\"\n\
             val f = \"1\"\n\
             \x20   ?.trim()\n\
             val g = \"1\"\n\
             \x20   + x\n\
             dependencies {\n\
             \x20   val x = y!!\n\
             \x20   api(\"org.a:a:1\")\n\
             }\n",
        );
        // The line `+ x` is a statement of its own.
        assert_eq!(values(&script, "a b c d e f g"), "1 1 1 1 1 ? 1");
        assert_eq!(declared(&script), ["api org.a:a:1 @17"]);
    }

    #[test]
    fn a_sign_at_the_start_of_a_line_starts_a_statement() {
        for sign in ["+", "-", "!", "~", "++", "--"] {
            for dialect in [Dialect::Groovy, Dialect::Kotlin] {
                let text = format!(
                    "val a = \"1\"\n\
                     {sign}x\n\
                     libraries {{\n\
                     \x20   {sign}\"org.a:a:1\"\n\
                     \x20   {sign}\"org.a:b:1\"\n\
                     }}\n"
                );
                let script = read(&text, dialect, |_| true);
                assert_eq!(value(&script, "a"), Some("1"), "{sign}");
                assert_eq!(
                    declared(&script),
                    ["- org.a:a:1 @4", "- org.a:b:1 @5"],
                    "{sign}"
                );
            }
        }
        // Other operators go on with the line before.
        for operator in ["&& x", "?: x", "* x", "== x"] {
            let script = groovy(&format!("a = '1'\n{operator}\n"));
            assert_eq!(value(&script, "a"), Some("?"), "{operator}");
        }
    }

    #[test]
    fn a_version_block_is_for_the_library_it_is_in_the_block_of() {
        let with_block = |script: &Script| {
            let declarations = script.declarations.iter();
            let with_block = declarations.filter(|declaration| declaration.version_changes);
            let symbols: Vec<_> = with_block.map(|found| found.symbol.as_str()).collect();
            symbols.join(" ")
        };

        let script = groovy(
            "version { x }\n\
             plugins { version { x } }\n\
             dependencies {\n\
             \x20   api 'org.a:a:1'\n\
             \x20   api('org.a:b:1') { version { strictly '2' } }\n\
             \x20   api 'org.a:c:1'\n\
             \x20   api('org.a:d:1') {\n\
             \x20       because 'x'\n\
             \x20       if (y) {\n\
             \x20           it.version { strictly '2' }\n\
             \x20           version { strictly '3' }\n\
             \x20       }\n\
             \x20   }\n\
             \x20   api 'org.a:e:1', { version({ strictly '2' }) }\n\
             \x20   api group: 'org.a', name: 'f', version: '1', { version { strictly '2' } }\n\
             \x20   api(group: 'org.a', name: 'g', version: '1') { version { strictly '2' } }\n\
             \x20   api group: 'org.a', name: 'h', version: '1'\n\
             \x20   api(group: 'org.a', name: 'i', version: '1') { because 'version' }\n\
             \x20   ['org.a:j:1', 'org.a:k:1'].each { api(it) { version { strictly '2' } } }\n\
             \x20   api('org.a:l:1') { version = { x } }\n\
             \x20   library('p', 'org.a', 'p').version { strictly '2' }\n\
             \x20   api('org.a:m:1') { versions { x }; version(x) { x }; version(x, { x }) }\n\
             \x20   constraints { api('org.a:n:1') { version { strictly '2' } }\n api 'org.a:o:1' }\n\
             }\n",
        );
        assert_eq!(
            with_block(&script),
            "org.a:b:1 org.a:d:1 org.a:e:1 org.a:f:1 org.a:g:1 org.a:j:1 org.a:k:1 org.a:p org.a:n:1"
        );
        assert_eq!(script.declarations.len(), 16);

        let script = kotlin(
            "dependencies {\n\
             \x20   api(\"org.a:a:1\") { (this as B).version { strictly(\"2\") } }\n\
             \x20   \"api\"(\"org.a\", \"b\", \"1\") { version { strictly(\"2\") } }\n\
             \x20   \"org.a:c:1\".let { api(it) { version { strictly(\"2\") } } }\n\
             \x20   api(\"org.a:d:1\")\n\
             \x20   api(\"org.a\", \"e\", \"1\")\n\
             }\n",
        );
        assert_eq!(with_block(&script), "org.a:a:1 org.a:b:1 org.a:c:1");
        assert_eq!(script.declarations.len(), 5);

        // Coordinates left out do not shift the rest.
        let script = read(
            "api 'x:a:1'\n\
             api group: 'x', name: 'b'\n\
             api('org.a:c:1') { version { x } }\n\
             api('org.a:d:1')\n",
            Dialect::Groovy,
            |group| group == "org.a",
        );
        assert_eq!(with_block(&script), "org.a:c:1");
        assert_eq!(script.declarations.len(), 2);
    }

    #[test]
    fn a_scope_is_the_configuration_a_library_is_declared_in() {
        let script = kotlin(
            "dependencies {\n\
             \x20   \"api\"(platform(\"org.a:a:1\"))\n\
             \x20   \"api\"(\"org.a\", \"b\", \"1\")\n\
             \x20   \"$conf\"(\"org.a:c:1\")\n\
             \x20   \"\"(\"org.a:d:1\")\n\
             \x20   add(\"api\", \"org.a:e:1\")\n\
             \x20   add(conf, \"org.a:f:1\")\n\
             \x20   add(\"org.a:g:1\")\n\
             \x20   add(\"$conf\", \"org.a:h:1\")\n\
             \x20   add(\"api\", mapOf(\"group\" to \"org.a\", \"name\" to \"i\"))\n\
             \x20   force(\"org.a:j:1\")\n\
             }\n",
        );
        assert_eq!(
            declared(&script),
            [
                "api org.a:a:1 @2",
                "api org.a:b:1 @3",
                "- org.a:c:1 @4",
                "- org.a:d:1 @5",
                "api org.a:e:1 @6",
                "- org.a:f:1 @7",
                "- org.a:g:1 @8",
                "- org.a:h:1 @9",
                "api org.a:i @10",
                "force org.a:j:1 @11",
            ]
        );

        // A configuration may be called `library` or `alias`.
        let script = groovy(
            "add 'api', 'org.a:a:1'\n\
             add 'org.a:b:1', 'org.a:c:1'\n\
             library 'org.a:d:1', 'org.a:e:1'\n\
             library('org.a:f:1')\n\
             library 'x', 'org.a:g:1'\n\
             alias('x').to('org.a:h:1')\n\
             alias('org.a:i:1').by('org.a:j:1')\n\
             other('x').to('org.a:k:1')\n",
        );
        assert_eq!(
            declared(&script),
            [
                "api org.a:a:1 @1",
                "- org.a:b:1 @2",
                "- org.a:c:1 @2",
                "library org.a:d:1 @3",
                "library org.a:e:1 @3",
                "library org.a:f:1 @4",
                "- org.a:g:1 @5",
                "- org.a:h:1 @6",
                "alias org.a:i:1 @7",
                "alias org.a:j:1 @7",
                "other org.a:k:1 @8",
            ]
        );
    }

    #[test]
    fn a_call_with_a_very_long_name_is_no_scope() {
        let scope = |len: usize| {
            let script = groovy(&format!("{}('org.a:a:1')\n", "n".repeat(len)));
            script.declarations.first().unwrap().scope.clone()
        };
        assert_eq!(scope(MAX_SCOPE_LEN), Some("n".repeat(MAX_SCOPE_LEN)));
        assert_eq!(scope(MAX_SCOPE_LEN + 1), None);

        let name = "n".repeat(MAX_SCOPE_LEN);
        let script = kotlin(&format!(
            "\"{name}\"(\"org.a:a:1\")
             \"{name}n\"(\"org.a:a:1\")
             add(\"{name}\", \"org.a:a:1\")
             add(\"{name}n\", \"org.a:a:1\")
"
        ));
        let scopes: Vec<_> = script
            .declarations
            .iter()
            .map(|declaration| declaration.scope.as_deref())
            .collect();
        assert_eq!(scopes, [Some(name.as_str()), None, Some(&name), None]);
    }

    #[test]
    fn what_a_plus_joins_to_coordinates_is_part_of_them() {
        let script = groovy(
            "api 'org.a:a:' + v\n\
             api 'org.a:b' + ':' + v\n\
             api 'org.a:c:' + '1' + \"$x\"\n\
             api('org.a:d:1.' +\n\
             \x20   v)\n\
             api('org.a:e:1.'\n\
             \x20   + v)\n\
             api 'org.a:f:1', 'org.a:g:1' - v\n\
             api 'org.a:h:1' + 'org.a:i:1'\n\
             api 'org.a:j:1' + v, 'org.a:k:1'\n\
             @Grab('org.a:l:' + v)\n\
             api 'org.a:m:1' +",
        );
        let text = |text: &str| Part::Text(text.to_owned());
        let parts: Vec<_> = script
            .declarations
            .iter()
            .map(|declaration| match &declaration.form {
                Form::Notation(parts) => parts.clone(),
                Form::Map { .. } => panic!("a notation"),
            })
            .collect();
        assert_eq!(
            parts,
            [
                vec![text("org.a:a:"), Part::Expr],
                vec![text("org.a:b"), text(":"), Part::Expr],
                vec![text("org.a:c:"), text("1"), Part::Var("x".to_owned())],
                vec![text("org.a:d:1."), Part::Expr],
                vec![text("org.a:e:1."), Part::Expr],
                vec![text("org.a:f:1")],
                vec![text("org.a:g:1")],
                vec![text("org.a:h:1"), text("org.a:i:1")],
                vec![text("org.a:j:1"), Part::Expr],
                vec![text("org.a:k:1")],
                vec![text("org.a:l:"), Part::Expr],
                vec![text("org.a:m:1")],
            ]
        );
        assert_eq!(
            declared(&script).get(1..3),
            Some(
                [
                    "api org.a:b: @2".to_owned(),
                    "api org.a:c:1$x @3".to_owned()
                ]
                .as_slice()
            )
        );
    }

    #[test]
    fn unwanted_groups_are_dropped_while_reading() {
        let script = read(
            "a 'org.a:a:1'\nb 'org.b:b:1'\nc \"$g:c:1\"\nd group: 'org.b', name: 'd'\ne 'org.a'\n",
            Dialect::Groovy,
            |group| group == "org.a",
        );
        assert_eq!(declared(&script), ["a org.a:a:1 @1", "c $g:c:1 @3"]);
    }

    #[test]
    fn unbalanced_brackets_do_not_stop_the_reader() {
        let script = groovy(")\n]\n}\nimplementation('org.a:a:1'\n}\napi 'org.a:b:1'\n");
        assert_eq!(
            declared(&script),
            ["implementation org.a:a:1 @4", "api org.a:b:1 @6"]
        );
    }

    #[test]
    fn deep_brackets_are_bounded() {
        let depth = 200_000;
        let mut text = "(".repeat(depth);
        text.push_str("api 'org.a:a:1'");
        text.push_str(&")".repeat(depth));
        text.push_str("\nimplementation 'org.a:b:1'\n");
        let script = groovy(&text);
        assert_eq!(script.declarations.len(), 2);
        assert_eq!(
            declared(&script).last().map(String::as_str),
            Some("implementation org.a:b:1 @2")
        );
    }
}
