//! The code of a file that can run again: loops, lambdas, methods and
//! classes.

use std::cmp::Reverse;
use std::ops::Range;

use tree_sitter::Node;

use super::has_modifiers;

/// The code of a file that can run again, by where it stands.
#[derive(Debug, Default)]
pub(super) struct Repeats {
    pieces: Vec<Piece>,
}

/// How often a piece of code runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Runs {
    /// As often as it likes.
    Again,
    /// Once for the loop around it: what a loop over a table goes through.
    OnceForLoop,
    /// Once in all: a constant of an enum, and what sets up the `static`
    /// fields of a type.
    Once,
}

/// A piece of code that can run again, or one in it that does not.
#[derive(Debug)]
struct Piece {
    code: Range<usize>,
    runs: Runs,
    /// The piece around this one, by its place in the list.
    outer: Option<usize>,
}

impl Repeats {
    /// Takes in `node`, a part of a node of the kind `around`, if its code can
    /// run again.
    pub(super) fn add(&mut self, node: Node<'_>, around: Option<&str>) {
        let mut code = node.byte_range();
        let mut runs = Runs::Again;
        match node.kind() {
            // What it starts with runs once, and what that declares lives on.
            "for_statement" => {
                let mut walker = node.walk();
                let first = node.children_by_field_name("init", &mut walker).last();
                code.start = first.map_or(code.start, |first| first.end_byte());
            }
            "constant_declaration" | "enum_constant" | "static_initializer" => {
                runs = Runs::Once;
            }
            "field_declaration" if has_modifiers(node, &["static"]) => runs = Runs::Once,
            // This sets up one object each time the code around it runs. So
            // does a constructor: the type around it can have many.
            "class_body"
                if matches!(around, Some("enum_constant" | "object_creation_expression")) =>
            {
                return;
            }
            "class_body"
            | "do_statement"
            | "enhanced_for_statement"
            | "enum_body"
            | "lambda_expression"
            | "method_declaration"
            | "while_statement" => {}
            _ => return,
        }
        self.pieces.push(Piece {
            code,
            runs,
            outer: None,
        });
        if node.kind() == "enhanced_for_statement"
            && let Some(value) = node.child_by_field_name("value")
        {
            self.pieces.push(Piece {
                code: value.byte_range(),
                runs: Runs::OnceForLoop,
                outer: None,
            });
        }
    }

    /// Puts the pieces in order, once all are taken in, and finds what is
    /// around each.
    pub(super) fn nest(&mut self) {
        self.pieces
            .sort_by_key(|piece| (piece.code.start, Reverse(piece.code.end)));
        // The pieces around the next one, each with where it ends.
        let mut around: Vec<(usize, usize)> = Vec::new();
        for (index, piece) in self.pieces.iter_mut().enumerate() {
            while around.pop_if(|(_, end)| *end <= piece.code.start).is_some() {}
            piece.outer = around.last().map(|(outer, _)| *outer);
            around.push((index, piece.code.end));
        }
    }

    /// The innermost code around `place` that can run again.
    pub(super) fn around(&self, place: usize) -> Option<&Range<usize>> {
        let after = self
            .pieces
            .partition_point(|piece| piece.code.start <= place);
        let mut piece = self.pieces.get(after.checked_sub(1)?)?;
        loop {
            let is_in = piece.code.contains(&place);
            match piece.runs {
                Runs::Again if is_in => return Some(&piece.code),
                Runs::Once if is_in => return None,
                _ => {}
            }
            let outer = self.pieces.get(piece.outer?)?;
            // What a loop goes through is not in the part that runs again.
            piece = if is_in {
                self.pieces.get(outer.outer?)?
            } else {
                outer
            };
        }
    }
}
