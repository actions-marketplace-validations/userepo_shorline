//! The tokens of a Gradle build script, in the Groovy or the Kotlin DSL.
//!
//! The lexer tells apart only what the script reader needs: names, string
//! literals with their `$` references, the punctuation that shapes calls,
//! maps and assignments, and line ends. Comments are dropped, and so is a
//! line end that a Groovy `\` continues.
//!
//! It never fails. An unclosed string ends at the end of its line, or of
//! the file for a triple-quoted one; an unclosed comment runs to the end
//! of the file. A `${…}` in a one-line string is followed to the end of
//! that line only, so one left open cannot hide the lines after it; one
//! that does span lines is read as an expression not worked out, and
//! what follows its first line as plain code.
//!
//! A Groovy slashy string, `/…/`, is read as one token when it closes on
//! its line, so a quote inside a pattern opens no string. One that spans
//! lines is read as plain code. A dollar slashy string, `$/…/$`, is one
//! token on any number of lines.

/// How deep strings may nest inside `${…}`. Deeper, their quotes are read
/// as plain characters. Real scripts nest one or two deep; the bound keeps
/// a crafted script from exhausting the stack.
const MAX_NESTING: usize = 16;

/// Words a value follows, where a name would be followed by an operator:
/// a `/` after one opens a slashy string.
const BEFORE_A_VALUE: &[&str] = &["assert", "case", "else", "in", "return", "throw"];

/// Which language a build script is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Dialect {
    /// `build.gradle`: in a string, `$a.b` reads the property path `a.b`.
    Groovy,
    /// `build.gradle.kts`: in a string, `$a.b` reads `a` alone, a
    /// triple-quoted string takes no escapes, and block comments nest.
    Kotlin,
}

/// One token of a script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Token {
    /// A name, such as `implementation` or `bouncycastleVersion`.
    Ident(String),
    /// A string literal.
    Str(Literal),
    /// One of `( ) [ ] { } , ; = : .`
    Sym(u8),
    /// An operator that changes what the name before it holds, such as
    /// `+=` or `?=`.
    Compound,
    /// `->`, which ends the names a closure or a lambda takes, or the
    /// condition of a branch.
    Arrow,
    /// `@`, which starts an annotation.
    At,
    /// `+`, which joins two strings.
    Plus,
    /// `-`, `!` or `~`, which may start a statement.
    Sign,
    /// `++` or `--`, which may start a statement or end one.
    Step,
    /// An operator that may end a statement: `!!`, the `?` of a Kotlin
    /// type, or the `>` that closes type arguments.
    Postfix,
    /// Any other run of operator characters, such as `==` or `?:`.
    Op,
    /// The end of a line.
    Newline,
    /// A number, a Groovy slashy string, or any other character.
    Other,
}

/// A string literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Literal {
    /// The text between the quotes, as written.
    pub(super) raw: String,
    /// The text, escapes worked out, and its `$` references.
    pub(super) parts: Vec<Part>,
}

/// A piece of a string literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Part {
    /// Text, escapes worked out.
    Text(String),
    /// `$name` or `${name}`: a reference to one name.
    Var(String),
    /// Any other `${…}`, or a Groovy `$a.b` path: an expression Shorline
    /// does not work out.
    Expr,
}

impl Literal {
    /// The literal's text, when it holds no reference.
    pub(super) fn plain(&self) -> Option<String> {
        let mut text = String::new();
        for part in &self.parts {
            match part {
                Part::Text(piece) => text.push_str(piece),
                Part::Var(_) | Part::Expr => return None,
            }
        }
        Some(text)
    }

    /// Whether the literal's own text holds a `:`, as coordinates do.
    pub(super) fn has_colon(&self) -> bool {
        self.parts
            .iter()
            .any(|part| matches!(part, Part::Text(text) if text.contains(':')))
    }
}

/// How far a `${…}` is followed: to the end of its line in a one-line
/// string, across lines in a triple-quoted one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lines {
    One,
    Many,
}

/// The last `/` read as an operator. It may belong to a pattern that is
/// not read as one token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slash {
    None,
    /// On this line, it divides, or starts a pattern as in
    /// `matching /a,$/`, or ends one.
    On(u32),
    /// It stood where only a pattern can start, which goes on until the
    /// next `/`.
    Open,
}

/// What the last token needs after it, line ends aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Needs {
    /// Nothing: a `/` divides.
    Nothing,
    /// A value, as after `+` or `=~`. The token may also be the last of a
    /// pattern such as `/a+$/`, so a `$/` opens no dollar slashy string.
    Operand,
    /// A value, as after `=` or `(`: a `$/` opens a dollar slashy string.
    Value,
}

/// The tokens of a script, each with the line it starts on.
pub(super) struct Lexer<'a> {
    text: &'a str,
    /// Where the next token starts, in bytes. Always on a character
    /// boundary between tokens.
    at: usize,
    line: u32,
    dialect: Dialect,
    /// The last token ends a value, as a name or `)` does: a `/` after it
    /// divides, and opens no slashy string.
    after_value: bool,
    needs: Needs,
    slash: Slash,
    /// No slashy string closes before this offset: a search from an
    /// earlier `/` ran to the end of its line without finding the end.
    no_slashy_before: usize,
    /// No dollar slashy string closes after the lexer: a search for the
    /// end of one ran to the end of the file.
    no_dollar_slashy: bool,
}

impl<'a> Lexer<'a> {
    pub(super) fn new(text: &'a str, dialect: Dialect) -> Self {
        Self {
            text,
            at: 0,
            line: 1,
            dialect,
            after_value: false,
            needs: Needs::Nothing,
            slash: Slash::None,
            no_slashy_before: 0,
            no_dollar_slashy: false,
        }
    }

    /// The byte `ahead` bytes past the lexer.
    fn byte(&self, ahead: usize) -> Option<u8> {
        self.text
            .as_bytes()
            .get(self.at.saturating_add(ahead))
            .copied()
    }

    fn rest(&self) -> &'a [u8] {
        self.text.as_bytes().get(self.at..).unwrap_or_default()
    }

    /// The text from `start` to the lexer.
    fn since(&self, start: usize) -> &'a str {
        self.text.get(start..self.at).unwrap_or_default()
    }

    fn step(&mut self, bytes: usize) {
        self.at = self.at.saturating_add(bytes).min(self.text.len());
    }

    fn new_line(&mut self) {
        self.line = self.line.saturating_add(1);
    }

    /// Steps over one character.
    fn step_char(&mut self) {
        let width = self
            .text
            .get(self.at..)
            .and_then(|rest| rest.chars().next())
            .map_or(1, char::len_utf8);
        self.step(width);
    }

    /// Skips to the end of the line, leaving the line end.
    fn skip_line(&mut self) {
        let rest = self.rest();
        let end = rest
            .iter()
            .position(|&byte| byte == b'\n')
            .unwrap_or(rest.len());
        self.step(end);
    }

    /// Steps over a Groovy `\` at the end of a line, and that line end: the
    /// statement goes on.
    fn continuation(&mut self) -> bool {
        let width = match self.rest() {
            [b'\\', b'\n', ..] => 2,
            [b'\\', b'\r', b'\n', ..] => 3,
            _ => return false,
        };
        if self.dialect != Dialect::Groovy {
            return false;
        }
        self.step(width);
        self.new_line();
        true
    }

    /// Skips a `/* … */` comment, nested ones too in Kotlin.
    fn skip_block_comment(&mut self) {
        self.step(2);
        let mut depth = 1_usize;
        while depth > 0 {
            let rest = self.rest();
            if rest.is_empty() {
                return;
            }
            if rest.starts_with(b"*/") {
                self.step(2);
                depth -= 1;
            } else if self.dialect == Dialect::Kotlin && rest.starts_with(b"/*") {
                self.step(2);
                depth = depth.saturating_add(1);
            } else {
                if rest.first() == Some(&b'\n') {
                    self.new_line();
                }
                // Byte by byte: every byte this loop stops at is ASCII, so
                // the comment ends on a character boundary.
                self.step(1);
            }
        }
    }

    fn ident(&mut self) -> &'a str {
        let start = self.at;
        let rest = self.rest();
        let end = rest
            .iter()
            .position(|&byte| !is_ident_byte(byte))
            .unwrap_or(rest.len());
        self.step(end);
        self.since(start)
    }

    /// A Kotlin name in backticks, such as `` `my-configuration` ``.
    fn backticked(&mut self) -> Token {
        let rest = self.rest().get(1..).unwrap_or_default();
        match rest.iter().position(|&byte| byte == b'`' || byte == b'\n') {
            Some(end) if rest.get(end) == Some(&b'`') => {
                let start = self.at.saturating_add(1);
                self.step(end.saturating_add(2));
                let name = self
                    .text
                    .get(start..self.at.saturating_sub(1))
                    .unwrap_or_default();
                Token::Ident(name.to_owned())
            }
            _ => {
                self.step(1);
                Token::Other
            }
        }
    }

    fn operator(&mut self) -> Token {
        let start = self.at;
        while let Some(byte) = self.byte(0) {
            let comment = byte == b'/' && matches!(self.byte(1), Some(b'/' | b'*'));
            if !is_operator(byte) || (comment && self.at > start) {
                break;
            }
            self.step(1);
        }
        let operator = self.since(start);
        if let Some(slash) = operator.find('/') {
            let starts = slash > 0 || self.needs != Needs::Nothing;
            self.slash = if starts && self.slash != Slash::Open {
                Slash::Open
            } else {
                Slash::On(self.line)
            };
        }
        match operator {
            "=" => Token::Sym(b'='),
            ":" => Token::Sym(b':'),
            "==" | "!=" | "<=" | ">=" | "===" | "!==" | "<=>" => Token::Op,
            "+" => Token::Plus,
            "-" | "!" | "~" => Token::Sign,
            "++" | "--" => Token::Step,
            operator if operator.ends_with('=') => Token::Compound,
            operator if operator.ends_with('?') && self.dialect == Dialect::Kotlin => {
                Token::Postfix
            }
            // A comparison that ends its line with `>` is taken for type
            // arguments too. It sets no name, so little is lost.
            operator if operator.ends_with('>') || operator.ends_with("!!") => Token::Postfix,
            _ => Token::Op,
        }
    }

    /// Steps over the Groovy slashy string that starts at the lexer, if
    /// one closes on this line; `\/` is a slash inside it. A `//` or `/*`
    /// closes none: it starts a comment, so the `/` at the lexer divides.
    fn slashy(&mut self) -> bool {
        if self.at < self.no_slashy_before {
            return false;
        }
        let inside = self.rest().get(1..).unwrap_or_default();
        let mut line_end = inside.len();
        let mut escaped = false;
        for (at, &byte) in inside.iter().enumerate() {
            if byte == b'\n' {
                line_end = at;
                break;
            }
            if escaped {
                escaped = false;
                continue;
            }
            match byte {
                b'\\' => escaped = true,
                b'/' if matches!(inside.get(at.saturating_add(1)), Some(b'/' | b'*')) => {
                    // No `/` before the comment finds an end either.
                    self.no_slashy_before = self.at.saturating_add(at).saturating_add(1);
                    return false;
                }
                b'/' => {
                    self.step(at.saturating_add(2));
                    return true;
                }
                _ => {}
            }
        }
        // Whatever `/` comes next on this line finds no end either: every
        // one of them is escaped, and its search starts where this one
        // passed it.
        self.no_slashy_before = self.at.saturating_add(line_end).saturating_add(1);
        false
    }

    /// Steps over the Groovy dollar slashy string that starts at the
    /// lexer, if it closes; `$$` and `$/` are a `$` and a `/` inside it.
    /// Where no value has to follow, or a `/` before it may have started a
    /// pattern, `$/` may be the end of one such as `/a $/`, and starts none.
    fn dollar_slashy(&mut self) -> bool {
        let ends_pattern = match self.slash {
            Slash::None => false,
            Slash::On(line) => line == self.line,
            Slash::Open => true,
        };
        if self.needs != Needs::Value || ends_pattern || self.no_dollar_slashy {
            return false;
        }
        let inside = self.rest().get(2..).unwrap_or_default();
        let mut lines = 0_u32;
        let mut escaped = false;
        for (at, pair) in inside.windows(2).enumerate() {
            if std::mem::take(&mut escaped) {
                continue;
            }
            match pair {
                b"$$" | b"$/" => escaped = true,
                b"/$" => {
                    self.line = self.line.saturating_add(lines);
                    self.step(at.saturating_add(4));
                    return true;
                }
                [b'\n', _] => lines = lines.saturating_add(1),
                _ => {}
            }
        }
        self.no_dollar_slashy = true;
        false
    }

    /// Reads the string literal that starts at the lexer, `depth` strings
    /// deep inside `${…}`.
    fn string(&mut self, depth: usize) -> Literal {
        let quote = self.byte(0).unwrap_or(b'"');
        let closing = [quote; 3];
        let triple = self.rest().starts_with(&closing);
        let width = if triple { 3 } else { 1 };
        self.step(width);
        // `'…'` is a Groovy string that takes no references, or a Kotlin
        // character.
        let references = quote == b'"';
        let escapes = !(triple && references && self.dialect == Dialect::Kotlin);

        let start = self.at;
        let mut parts = Vec::new();
        let mut run = self.at;
        let end = loop {
            let Some(byte) = self.byte(0) else {
                push_text(&mut parts, self.since(run));
                break self.at;
            };
            let closes = byte == quote && (!triple || self.rest().starts_with(&closing));
            if closes && triple {
                // Of more than three quotes, the last three close.
                let quotes = self.rest().iter().take_while(|&&byte| byte == quote);
                self.step(quotes.count().saturating_sub(closing.len()));
            }
            if closes || (byte == b'\n' && !triple) {
                push_text(&mut parts, self.since(run));
                let end = self.at;
                if closes {
                    self.step(width);
                }
                break end;
            }
            match byte {
                b'\n' => {
                    self.new_line();
                    self.step(1);
                }
                b'\\' if escapes => {
                    push_text(&mut parts, self.since(run));
                    self.escape(&mut parts);
                    run = self.at;
                }
                b'$' if references => {
                    push_text(&mut parts, self.since(run));
                    let lines = if triple { Lines::Many } else { Lines::One };
                    self.reference(&mut parts, depth, lines);
                    run = self.at;
                }
                // Byte by byte: the bytes this loop stops at are ASCII, so
                // each text run ends on a character boundary.
                _ => self.step(1),
            }
        };
        Literal {
            raw: self.text.get(start..end).unwrap_or_default().to_owned(),
            parts,
        }
    }

    /// Reads the escape at the lexer, a backslash and what follows.
    fn escape(&mut self, parts: &mut Vec<Part>) {
        self.step(1);
        let Some(byte) = self.byte(0) else {
            return;
        };
        let decoded = match byte {
            b'n' => '\n',
            b't' => '\t',
            b'r' => '\r',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'u' => {
                let code = self
                    .text
                    .get(self.at.saturating_add(1)..self.at.saturating_add(5))
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                    .and_then(char::from_u32);
                if let Some(decoded) = code {
                    self.step(5);
                    push_char(parts, decoded);
                    return;
                }
                'u'
            }
            b'\n' => {
                // A Groovy line continuation.
                self.new_line();
                self.step(1);
                return;
            }
            b'\r' if self.byte(1) == Some(b'\n') => {
                self.new_line();
                self.step(2);
                return;
            }
            _ => {
                let start = self.at;
                self.step_char();
                push_text(parts, self.since(start));
                return;
            }
        };
        self.step(1);
        push_char(parts, decoded);
    }

    /// Reads the reference at the lexer, a `$` and what follows. A `${…}`
    /// left open leaves the lexer where the search for its end stopped.
    fn reference(&mut self, parts: &mut Vec<Part>, depth: usize, lines: Lines) {
        self.step(1);
        match self.byte(0) {
            Some(b'{') => {
                self.step(1);
                let start = self.at;
                let name = self
                    .skip_expression(depth, lines)
                    .and_then(|end| self.text.get(start..end))
                    .map(str::trim)
                    .filter(|expression| is_identifier(expression));
                parts.push(name.map_or(Part::Expr, |name| Part::Var(name.to_owned())));
            }
            Some(byte) if is_ident_start(byte) => {
                let name = self.ident();
                let mut path = false;
                while self.dialect == Dialect::Groovy
                    && self.byte(0) == Some(b'.')
                    && self.byte(1).is_some_and(is_ident_start)
                {
                    self.step(1);
                    self.ident();
                    path = true;
                }
                parts.push(if path {
                    Part::Expr
                } else {
                    Part::Var(name.to_owned())
                });
            }
            _ => push_text(parts, "$"),
        }
    }

    /// Skips the code of a `${…}` up to its closing brace, which it steps
    /// over, and returns where that brace is. Returns `None` when there is
    /// none before the end of the file, or of the line for [`Lines::One`]:
    /// the lexer then stops there.
    fn skip_expression(&mut self, depth: usize, lines: Lines) -> Option<usize> {
        let mut braces = 0_usize;
        loop {
            let byte = self.byte(0)?;
            match byte {
                b'\n' if lines == Lines::One => return None,
                b'}' if braces == 0 => {
                    let end = self.at;
                    self.step(1);
                    return Some(end);
                }
                b'}' => {
                    braces -= 1;
                    self.step(1);
                }
                b'{' => {
                    braces = braces.saturating_add(1);
                    self.step(1);
                }
                b'"' | b'\'' if depth < MAX_NESTING => {
                    self.string(depth.saturating_add(1));
                }
                b'\n' => {
                    self.new_line();
                    self.step(1);
                }
                _ => self.step(1),
            }
        }
    }
}

impl Iterator for Lexer<'_> {
    type Item = (Token, u32);

    fn next(&mut self) -> Option<(Token, u32)> {
        loop {
            let byte = self.byte(0)?;
            let line = self.line;
            let token = match byte {
                b'\n' => {
                    self.step(1);
                    self.new_line();
                    Token::Newline
                }
                b' ' | b'\t' | b'\r' | b'\x0c' => {
                    self.step(1);
                    continue;
                }
                b'\\' if self.continuation() => continue,
                b'/' if self.byte(1) == Some(b'/') => {
                    self.skip_line();
                    continue;
                }
                b'/' if self.byte(1) == Some(b'*') => {
                    self.skip_block_comment();
                    continue;
                }
                b'#' if self.at == 0 && self.byte(1) == Some(b'!') => {
                    self.skip_line();
                    continue;
                }
                b'/' if self.dialect == Dialect::Groovy && !self.after_value && self.slashy() => {
                    Token::Other
                }
                b'$' if self.dialect == Dialect::Groovy
                    && self.byte(1) == Some(b'/')
                    && self.dollar_slashy() =>
                {
                    Token::Other
                }
                b'"' | b'\'' => Token::Str(self.string(0)),
                b'`' => self.backticked(),
                b'(' | b')' | b'[' | b']' | b'{' | b'}' | b',' | b';' => {
                    self.step(1);
                    Token::Sym(byte)
                }
                b'.' if self.byte(1) == Some(b'.') => {
                    while self.byte(0) == Some(b'.') {
                        self.step(1);
                    }
                    Token::Op
                }
                b'.' => {
                    self.step(1);
                    Token::Sym(b'.')
                }
                _ if is_ident_start(byte) => Token::Ident(self.ident().to_owned()),
                _ if byte.is_ascii_digit() => {
                    let rest = self.rest();
                    let end = rest
                        .iter()
                        .position(|&byte| !(is_ident_byte(byte) || byte == b'.'))
                        .unwrap_or(rest.len());
                    self.step(end);
                    Token::Other
                }
                b'-' if self.byte(1) == Some(b'>') => {
                    self.step(2);
                    Token::Arrow
                }
                b'@' => {
                    self.step(1);
                    Token::At
                }
                _ if is_operator(byte) => self.operator(),
                _ => {
                    self.step_char();
                    Token::Other
                }
            };
            self.after_value = match &token {
                Token::Ident(word) => !BEFORE_A_VALUE.contains(&word.as_str()),
                Token::Str(_) | Token::Sym(b')' | b']') => true,
                // A number, a `$/…/$`, or the `$` of a pattern that ends in `$/`.
                Token::Other => byte.is_ascii_digit() || byte == b'$',
                _ => false,
            };
            self.needs = match &token {
                Token::Newline => self.needs,
                Token::Ident(word) if BEFORE_A_VALUE.contains(&word.as_str()) => Needs::Value,
                Token::Sym(b'=' | b'(' | b'[' | b'{' | b',' | b':') | Token::Compound => {
                    Needs::Value
                }
                Token::Op | Token::Plus | Token::Sign | Token::Arrow => Needs::Operand,
                _ => Needs::Nothing,
            };
            return Some((token, line));
        }
    }
}

fn push_text(parts: &mut Vec<Part>, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(Part::Text(last)) = parts.last_mut() {
        last.push_str(text);
    } else {
        parts.push(Part::Text(text.to_owned()));
    }
}

fn push_char(parts: &mut Vec<Part>, decoded: char) {
    push_text(parts, decoded.encode_utf8(&mut [0; 4]));
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Whether `text` is one name, such as `bouncycastleVersion`.
pub(super) fn is_identifier(text: &str) -> bool {
    text.as_bytes()
        .first()
        .is_some_and(|&byte| is_ident_start(byte))
        && text.bytes().all(is_ident_byte)
}

fn is_operator(byte: u8) -> bool {
    matches!(
        byte,
        b'=' | b'!'
            | b'<'
            | b'>'
            | b'+'
            | b'-'
            | b'*'
            | b'/'
            | b'%'
            | b'&'
            | b'|'
            | b'^'
            | b'~'
            | b'?'
            | b':'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(text: &str, dialect: Dialect) -> Vec<Token> {
        Lexer::new(text, dialect).map(|(token, _)| token).collect()
    }

    fn literal(text: &str, dialect: Dialect) -> Literal {
        let found: Vec<Literal> = tokens(text, dialect)
            .into_iter()
            .filter_map(|token| match token {
                Token::Str(literal) => Some(literal),
                _ => None,
            })
            .collect();
        assert_eq!(found.len(), 1, "{text}: {found:?}");
        found.into_iter().next().unwrap()
    }

    fn text(value: &str) -> Part {
        Part::Text(value.to_owned())
    }

    fn var(name: &str) -> Part {
        Part::Var(name.to_owned())
    }

    #[test]
    fn a_call_is_a_name_a_parenthesis_and_a_string() {
        assert_eq!(
            tokens("implementation(\"a:b:1\")\n", Dialect::Kotlin),
            [
                Token::Ident("implementation".to_owned()),
                Token::Sym(b'('),
                Token::Str(Literal {
                    raw: "a:b:1".to_owned(),
                    parts: vec![text("a:b:1")]
                }),
                Token::Sym(b')'),
                Token::Newline,
            ]
        );
    }

    #[test]
    fn every_quoting_style_is_a_string() {
        for dialect in [Dialect::Groovy, Dialect::Kotlin] {
            for written in ["'a:b:1'", "\"a:b:1\"", "'''a:b:1'''", "\"\"\"a:b:1\"\"\""] {
                assert_eq!(
                    literal(written, dialect).plain().as_deref(),
                    Some("a:b:1"),
                    "{written}"
                );
            }
        }
    }

    #[test]
    fn references_are_read_in_double_quotes_only() {
        let groovy = Dialect::Groovy;
        assert_eq!(
            literal("\"a:b:$v\"", groovy).parts,
            [text("a:b:"), var("v")]
        );
        assert_eq!(
            literal("\"a:b:${v}\"", groovy).parts,
            [text("a:b:"), var("v")]
        );
        assert_eq!(
            literal("\"a:b:${ v }-x\"", groovy).parts,
            [text("a:b:"), var("v"), text("-x")]
        );
        assert_eq!(
            literal("'a:b:$v'", groovy).plain().as_deref(),
            Some("a:b:$v")
        );
        assert_eq!(
            literal("\"cost: $5\"", groovy).plain().as_deref(),
            Some("cost: $5")
        );
    }

    #[test]
    fn a_property_path_is_an_expression_in_groovy_only() {
        assert_eq!(
            literal("\"a:b:$versions.bc\"", Dialect::Groovy).parts,
            [text("a:b:"), Part::Expr]
        );
        assert_eq!(
            literal("\"a:b:$versions.bc\"", Dialect::Kotlin).parts,
            [text("a:b:"), var("versions"), text(".bc")]
        );
        assert_eq!(
            literal("\"a:b:${libs.versions.bc.get()}\"", Dialect::Kotlin).parts,
            [text("a:b:"), Part::Expr]
        );
    }

    #[test]
    fn strings_inside_a_reference_do_not_end_the_literal() {
        let found = literal("\"a:b:${property(\"bc.version\")}\" + x", Dialect::Kotlin);
        assert_eq!(found.parts, [text("a:b:"), Part::Expr]);
    }

    #[test]
    fn a_string_goes_on_after_a_backslash_at_the_end_of_a_line() {
        for end in ["\n", "\r\n"] {
            for quote in ["'", "\"", "'''", "\"\"\""] {
                let script = format!("{quote}a\\{end}b{quote} c");
                let found: Vec<_> = Lexer::new(&script, Dialect::Groovy).collect();
                let [(Token::Str(literal), 1), (Token::Ident(name), 2)] = found.as_slice() else {
                    panic!("{script}: {found:?}");
                };
                assert_eq!(literal.parts, [text("ab")], "{script}");
                assert_eq!(name, "c");
            }
        }
    }

    #[test]
    fn escapes_are_worked_out_except_in_kotlin_raw_strings() {
        assert_eq!(
            literal(r#""a\"b\$cA\n""#, Dialect::Groovy)
                .plain()
                .as_deref(),
            Some("a\"b$cA\n")
        );
        assert_eq!(
            literal(r#""""a\nb""""#, Dialect::Kotlin).plain().as_deref(),
            Some("a\\nb")
        );
        assert_eq!(
            literal(r"'it\'s'", Dialect::Groovy).plain().as_deref(),
            Some("it's")
        );
    }

    #[test]
    fn comments_are_dropped_and_nest_in_kotlin() {
        let groovy = tokens("a // 'x:y:1'\n/* 'x:y:1' */ b", Dialect::Groovy);
        assert_eq!(
            groovy,
            [
                Token::Ident("a".to_owned()),
                Token::Newline,
                Token::Ident("b".to_owned())
            ]
        );
        let kotlin = tokens("/* /* inner */ 'x:y:1' */ b", Dialect::Kotlin);
        assert_eq!(kotlin, [Token::Ident("b".to_owned())]);
        // In Groovy the first `*/` ends the comment.
        let flat = tokens("/* /* inner */ b", Dialect::Groovy);
        assert_eq!(flat, [Token::Ident("b".to_owned())]);
    }

    #[test]
    fn operators_and_punctuation_are_told_apart() {
        assert_eq!(
            tokens("a = b == c += d ?: e: f.g", Dialect::Groovy),
            [
                Token::Ident("a".to_owned()),
                Token::Sym(b'='),
                Token::Ident("b".to_owned()),
                Token::Op,
                Token::Ident("c".to_owned()),
                Token::Compound,
                Token::Ident("d".to_owned()),
                Token::Op,
                Token::Ident("e".to_owned()),
                Token::Sym(b':'),
                Token::Ident("f".to_owned()),
                Token::Sym(b'.'),
                Token::Ident("g".to_owned()),
            ]
        );
        assert_eq!(
            tokens("1.86 `my-conf` é", Dialect::Kotlin),
            [
                Token::Other,
                Token::Ident("my-conf".to_owned()),
                Token::Other
            ]
        );
    }

    #[test]
    fn an_operator_that_changes_a_name_is_told_from_a_comparison() {
        let kinds = |text: &str| -> Vec<Token> {
            tokens(text, Dialect::Groovy)
                .into_iter()
                .filter(|token| !matches!(token, Token::Ident(_)))
                .collect()
        };
        for changing in ["+=", "-=", "*=", "**=", "%=", "<<=", ">>>=", "|=", "?="] {
            assert_eq!(
                kinds(&format!("a {changing} b")),
                [Token::Compound],
                "{changing}"
            );
        }
        for comparing in ["==", "!=", "<=", ">=", "===", "!==", "=~", "==~", "<=>"] {
            assert_eq!(
                kinds(&format!("a {comparing} b")),
                [Token::Op],
                "{comparing}"
            );
        }
    }

    #[test]
    fn a_groovy_slashy_string_is_one_token() {
        let quote = Token::Str(Literal {
            raw: "x".to_owned(),
            parts: vec![text("x")],
        });
        let name = |name: &str| Token::Ident(name.to_owned());
        // The quotes inside the pattern open no string.
        assert_eq!(
            tokens("a =~ /\"\"\"it's\\/\"/\n'x'", Dialect::Groovy),
            [
                name("a"),
                Token::Op,
                Token::Other,
                Token::Newline,
                quote.clone()
            ]
        );
        // After a value, a slash divides.
        assert_eq!(
            tokens("a / b / 'x'", Dialect::Groovy),
            [name("a"), Token::Op, name("b"), Token::Op, quote.clone()]
        );
        for value in ["a", "f(1)", "a[0]", "'x'", "1"] {
            let found = tokens(&format!("{value} / 2 / 'x'"), Dialect::Groovy);
            assert_eq!(
                found.get(found.len().saturating_sub(4)..),
                Some([Token::Op, Token::Other, Token::Op, quote.clone()].as_slice()),
                "{value}"
            );
        }
        // After a word a value follows, it is a pattern.
        assert_eq!(
            tokens("return /'/ + 'x'", Dialect::Groovy),
            [name("return"), Token::Other, Token::Plus, quote.clone()]
        );
        // One that does not close on its line is not a slashy string, and
        // Kotlin has none.
        assert_eq!(
            tokens("= / 'x'\n/", Dialect::Groovy),
            [
                Token::Sym(b'='),
                Token::Op,
                quote.clone(),
                Token::Newline,
                Token::Op
            ]
        );
        assert_eq!(
            tokens("= /a/ 'x'", Dialect::Kotlin),
            [
                Token::Sym(b'='),
                Token::Op,
                name("a"),
                Token::Op,
                quote.clone()
            ]
        );
        // A comment closes none: its text is not read, so the quotes in
        // it open no string.
        for comment in ["// it's \"\"\"", "/* it's \"\"\" */"] {
            assert_eq!(
                tokens(&format!("a = b\n / c {comment}\n'x'"), Dialect::Groovy),
                [
                    name("a"),
                    Token::Sym(b'='),
                    name("b"),
                    Token::Newline,
                    Token::Op,
                    name("c"),
                    Token::Newline,
                    quote.clone()
                ],
                "{comment}"
            );
        }
    }

    #[test]
    fn a_groovy_backslash_continues_a_line() {
        for text in ["a \\\nb", "a \\\r\nb", "a\\\n\\\nb"] {
            let found: Vec<_> = Lexer::new(text, Dialect::Groovy).collect();
            let line = u32::try_from(text.lines().count()).unwrap();
            assert_eq!(
                found,
                [
                    (Token::Ident("a".to_owned()), 1),
                    (Token::Ident("b".to_owned()), line)
                ],
                "{text:?}"
            );
            assert!(tokens(text, Dialect::Kotlin).contains(&Token::Newline));
        }
        // Not where more follows it.
        assert!(tokens("a \\ \nb", Dialect::Groovy).contains(&Token::Newline));
        assert_eq!(tokens("\\", Dialect::Groovy), [Token::Other]);
    }

    #[test]
    fn a_groovy_dollar_slashy_string_is_one_token() {
        let name = |name: &str| Token::Ident(name.to_owned());
        for inside in [
            " it's \"\"\" ( ",
            "\n (\n it's\n",
            "",
            "a/b$c",
            "$/$ (",
            "a$$",
            "\u{e9}(",
        ] {
            for before in ["(", "[", "{", ",", ":", "=", "+=", "return", "=\n"] {
                let expected = [
                    tokens(before, Dialect::Groovy),
                    vec![Token::Other, name("b")],
                ];
                assert_eq!(
                    tokens(&format!("{before} $/{inside}/$ b"), Dialect::Groovy),
                    expected.concat(),
                    "{before} $/{inside}/$"
                );
            }
        }
        // Its lines are counted.
        let lines: Vec<u32> = Lexer::new("= $/\n\n/$ a\nb", Dialect::Groovy)
            .map(|(_, line)| line)
            .collect();
        assert_eq!(lines, [1, 1, 3, 3, 4]);
        // The `$/` that ends a pattern starts none, nor does one that does
        // not close, and Kotlin has none.
        for (text, dialect) in [
            ("f /a+$/\nb /$", Dialect::Groovy),
            ("f / $/\nb /$", Dialect::Groovy),
            ("= /\na $/\nb /$", Dialect::Groovy),
            ("= /\n$/\nb /$", Dialect::Groovy),
            ("f /\n$/\nb /$", Dialect::Groovy),
            ("f /\na $/\nb /$", Dialect::Groovy),
            ("f /\na+$/\nb /$", Dialect::Groovy),
            ("f /a,$/\nb /$", Dialect::Groovy),
            ("f =~/a,$/\nb /$", Dialect::Groovy),
            ("= /\na,$/\nb /$", Dialect::Groovy),
            ("f =~/\na,$/\nb /$", Dialect::Groovy),
            ("f =~ /\na,$/\nb /$", Dialect::Groovy),
            ("f + /\na,$/\nb /$", Dialect::Groovy),
            ("f = ~ /\na,$/\nb /$", Dialect::Groovy),
            ("{ f -> /\na,$/\nb /$", Dialect::Groovy),
            ("return /\na,$/\nb /$", Dialect::Groovy),
            ("= $/\nb", Dialect::Groovy),
            ("= $/\nb $/$", Dialect::Groovy),
            ("= $/\nb /$", Dialect::Kotlin),
        ] {
            assert!(tokens(text, dialect).contains(&name("b")), "{text}");
        }
        // The `/` that ends a pattern after a `$` starts no other.
        let found = tokens("f /a,$/, 'c/d'", Dialect::Groovy);
        assert_eq!(found.last(), tokens("'c/d'", Dialect::Groovy).last());
        // A `/` that divides, or a pattern that has ended, stops none on a
        // later line.
        for before in [
            "a / c",
            "a /= c",
            "a { } / c",
            "a++ / c",
            "(a\n/ c)",
            "= /\na/",
            "= /\na+/",
            "= /\na,$/",
            "= /a/",
            "f =~/a/",
            "f /a,$/",
            "f /a,$/, 'c/d'",
        ] {
            let found = tokens(&format!("{before}\n= $/ b\n/$"), Dialect::Groovy);
            assert_eq!(found.last(), Some(&Token::Other), "{before}");
            assert!(!found.contains(&name("b")), "{before}");
        }
    }

    #[test]
    fn many_open_dollar_slashy_strings_are_read_quickly() {
        let script = "= $/\n".repeat(200_000);
        let started = std::time::Instant::now();
        let count = Lexer::new(&script, Dialect::Groovy).count();
        assert!(count >= 200_000);
        assert!(
            started.elapsed().as_secs() < 10,
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn the_last_three_of_many_quotes_close_a_string() {
        for dialect in [Dialect::Groovy, Dialect::Kotlin] {
            for quote in ["'", "\""] {
                for inside in ["", "a", "a Q", "a QbQ", "aQQ", "QaQQ", "Q"] {
                    let inside = inside.replace('Q', quote);
                    let open = quote.repeat(3);
                    let written = format!("{open}{inside}{open} b");
                    let found = literal(&written, dialect);
                    assert_eq!(found.plain(), Some(inside.clone()), "{written}");
                    assert_eq!(found.raw, inside, "{written}");
                    assert_eq!(
                        tokens(&written, dialect).last(),
                        Some(&Token::Ident("b".to_owned())),
                        "{written}"
                    );
                }
            }
        }
    }

    #[test]
    fn many_slashes_that_open_no_slashy_string_are_read_quickly() {
        // Each `/` here is escaped for the one before it, so none closes;
        // nor does the comment that ends the second line.
        let slashes = "\\/".repeat(100_000);
        let script = format!("= /{slashes}\n= /{slashes} // a\n");
        let started = std::time::Instant::now();
        let count = Lexer::new(&script, Dialect::Groovy).count();
        assert!(count > 200_000);
        assert!(
            started.elapsed().as_secs() < 10,
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn an_operator_that_may_end_a_statement_is_told_from_the_rest() {
        let last = |text: &str, dialect| tokens(text, dialect).pop();
        for dialect in [Dialect::Groovy, Dialect::Kotlin] {
            for ending in ["a!!", "List<a>", "Map<a, List<b>>", "Class<*>"] {
                assert_eq!(last(ending, dialect), Some(Token::Postfix), "{ending}");
            }
            for open in ["a *", "a &&", "a ?:", "a <", "a <=>"] {
                assert_eq!(last(open, dialect), Some(Token::Op), "{open}");
            }
            assert_eq!(last("a +", dialect), Some(Token::Plus));
            for sign in ["a -", "!", "~"] {
                assert_eq!(last(sign, dialect), Some(Token::Sign), "{sign}");
            }
            for step in ["a++", "--"] {
                assert_eq!(last(step, dialect), Some(Token::Step), "{step}");
            }
        }
        // A Kotlin type may end with `?`; in Groovy, `? b : c` goes on.
        assert_eq!(last("List<a>?", Dialect::Kotlin), Some(Token::Postfix));
        assert_eq!(last("a ?", Dialect::Kotlin), Some(Token::Postfix));
        assert_eq!(last("a ?", Dialect::Groovy), Some(Token::Op));
    }

    #[test]
    fn an_arrow_and_an_at_sign_are_their_own_tokens() {
        let name = |name: &str| Token::Ident(name.to_owned());
        assert_eq!(
            tokens("{ a -> b - c > d }", Dialect::Kotlin),
            [
                Token::Sym(b'{'),
                name("a"),
                Token::Arrow,
                name("b"),
                Token::Sign,
                name("c"),
                Token::Postfix,
                name("d"),
                Token::Sym(b'}')
            ]
        );
        // With no space around it, too.
        assert_eq!(
            tokens("a->-b", Dialect::Groovy),
            [name("a"), Token::Arrow, Token::Sign, name("b")]
        );
        assert_eq!(
            tokens("@Field a", Dialect::Groovy),
            [Token::At, name("Field"), name("a")]
        );
    }

    #[test]
    fn lines_are_counted_inside_strings_and_comments() {
        let lines: Vec<(Token, u32)> = Lexer::new("/*\n\n*/ a\n'''x\ny''' b\n\"c", Dialect::Groovy)
            .filter(|(token, _)| !matches!(token, Token::Newline))
            .collect();
        let at: Vec<u32> = lines.iter().map(|(_, line)| *line).collect();
        assert_eq!(at, [3, 4, 5, 6]);
    }

    #[test]
    fn an_unclosed_string_ends_at_its_line_or_the_file() {
        let found = tokens("'a:b\nc", Dialect::Groovy);
        assert_eq!(
            found,
            [
                Token::Str(Literal {
                    raw: "a:b".to_owned(),
                    parts: vec![text("a:b")]
                }),
                Token::Newline,
                Token::Ident("c".to_owned()),
            ]
        );
        assert_eq!(
            literal("\"\"\"a\nb", Dialect::Kotlin).plain().as_deref(),
            Some("a\nb")
        );
        assert_eq!(
            literal("\"a:${b(\"c", Dialect::Kotlin).parts,
            [text("a:"), Part::Expr]
        );
    }

    #[test]
    fn an_unclosed_reference_ends_at_its_line_in_a_one_line_string() {
        let found = tokens("\"a:${b\n'c:d'\n", Dialect::Groovy);
        assert_eq!(
            found,
            [
                Token::Str(Literal {
                    raw: "a:${b".to_owned(),
                    parts: vec![text("a:"), Part::Expr]
                }),
                Token::Newline,
                Token::Str(Literal {
                    raw: "c:d".to_owned(),
                    parts: vec![text("c:d")]
                }),
                Token::Newline,
            ]
        );
        // A triple-quoted string takes a reference that spans lines.
        assert_eq!(
            literal("\"\"\"a:${\n  b\n}:c\"\"\"", Dialect::Kotlin).parts,
            [text("a:"), var("b"), text(":c")]
        );
        // A one-line string does not: the reference is not worked out, and
        // its other lines are plain code.
        let found = tokens("\"x:${\n  b\n}\"\n", Dialect::Kotlin);
        assert_eq!(
            found,
            [
                Token::Str(Literal {
                    raw: "x:${".to_owned(),
                    parts: vec![text("x:"), Part::Expr]
                }),
                Token::Newline,
                Token::Ident("b".to_owned()),
                Token::Newline,
                Token::Sym(b'}'),
                Token::Str(Literal {
                    raw: String::new(),
                    parts: vec![]
                }),
                Token::Newline,
            ]
        );
        // Lines are counted from where the open reference ends.
        let lines: Vec<u32> = Lexer::new("\"${a\n\n'b'", Dialect::Groovy)
            .map(|(_, line)| line)
            .collect();
        assert_eq!(lines, [1, 1, 2, 3]);
    }

    #[test]
    fn many_unclosed_references_are_read_quickly() {
        let lines = 30_000;
        let script = "\"${ x\n".repeat(lines);
        let started = std::time::Instant::now();
        let strings = Lexer::new(&script, Dialect::Kotlin)
            .filter(|(token, _)| matches!(token, Token::Str(_)))
            .count();
        assert_eq!(strings, lines);
        assert!(
            started.elapsed().as_secs() < 10,
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn deeply_nested_references_stay_bounded() {
        let depth = 100_000;
        let mut script = String::new();
        for _ in 0..depth {
            script.push_str("\"${");
        }
        for _ in 0..depth {
            script.push_str("}\"");
        }
        let count = Lexer::new(&script, Dialect::Kotlin).count();
        assert!(count >= 1);
    }
}
