//! Line numbers for byte offsets in a build file.

use shorline_core::LineNumber;

/// Where each line of a text starts, to find the line of an offset
/// without counting from the top each time.
pub(crate) struct LineStarts(Vec<usize>);

impl LineStarts {
    pub(crate) fn new(text: &str) -> Self {
        let after_newlines = text.match_indices('\n').map(|(at, _)| at.saturating_add(1));
        Self(std::iter::once(0).chain(after_newlines).collect())
    }

    /// The line, counted from 1, that the byte at `offset` is on.
    pub(crate) fn line_of(&self, offset: usize) -> Option<LineNumber> {
        let line = self.0.partition_point(|&start| start <= offset);
        LineNumber::new(u32::try_from(line).ok()?)
    }
}
