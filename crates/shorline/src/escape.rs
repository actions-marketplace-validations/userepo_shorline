//! Keeps text from the scanned tree from acting on whatever shows it.
//!
//! File names and algorithm names may be a stranger's, as in a pull request.
//! The functions here write them so that a terminal, a CI log or a web page
//! shows them and does nothing else.

use std::fmt::Write;

/// `text` with everything that a terminal or a CI log acts on written as
/// an escape such as `\n` or `\u{1b}`.
///
/// That includes `##`: GitHub's runner takes `##[name]` for a command
/// wherever it is in a line, and Azure's takes `##vso[name]`.
pub(crate) fn printable(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for character in text.chars() {
        if is_active(character) {
            shown.extend(character.escape_default());
        } else {
            shown.push(character);
        }
    }
    shown.replace("##", r"#\u{23}")
}

/// The JSON document `json` with the same things written as JSON escapes,
/// so it still means the same.
pub(crate) fn printable_json(json: &str) -> String {
    let mut shown = String::with_capacity(json.len());
    for character in json.chars() {
        // JSON text holds no control character below DEL but the line
        // breaks between its values.
        if character >= '\u{7f}' && is_active(character) {
            for unit in character.encode_utf16(&mut [0; 2]) {
                // Writing to a `String` does not fail.
                let _ = write!(shown, "\\u{unit:04x}");
            }
        } else {
            shown.push(character);
        }
    }
    shown.replace("##", r"#\u0023")
}

/// `text` as a Markdown code span that holds no markup, HTML or link.
///
/// The span is an HTML element: GitHub makes links of issue numbers and
/// commit hashes in plain text, even where they are written as entities,
/// and a span in backticks takes no entities.
pub(crate) fn markdown_code(text: &str) -> String {
    let mut span = "<code>".to_owned();
    for character in printable(text).chars() {
        // A slash or a hyphen inside a table cell is no markup.
        if character.is_ascii_punctuation() && !matches!(character, '/' | '-') {
            span.push_str("&#");
            span.push_str(&u32::from(character).to_string());
            span.push(';');
        } else {
            span.push(character);
        }
    }
    span.push_str("</code>");
    span
}

/// Whether a terminal or a log viewer acts on `character`: a control
/// character, or an invisible one that reorders or hides text.
fn is_active(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name with a line break, terminal sequences, reordered and hidden
    /// text, and commands to CI runners.
    const HOSTILE: &str =
        "a\n::error::b\r\u{1b}[31m\u{7f}\u{9b}2J\u{202e}\u{e0041}é\\##[error]###vso[x]####";

    #[test]
    fn printable_text_drives_no_terminal_and_no_runner() {
        assert_eq!(
            printable(HOSTILE),
            r"a\n::error::b\r\u{1b}[31m\u{7f}\u{9b}2J\u{202e}\u{e0041}é\#\u{23}[error]#\u{23}#vso[x]#\u{23}#\u{23}"
        );
        assert_eq!(printable("src/C#/Keys.java:7"), "src/C#/Keys.java:7");
    }

    #[test]
    fn printable_json_does_neither_and_means_the_same() {
        let document = serde_json::json!({ HOSTILE: [HOSTILE, "plain", 1] });
        let json = printable_json(&serde_json::to_string_pretty(&document).unwrap());
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, document);
        assert!(!json.contains("##"), "{json}");
        assert!(!json.chars().any(|c| is_active(c) && c != '\n'), "{json:?}");
        // The line breaks between values stay.
        assert_eq!(json.lines().count(), 7, "{json}");
    }

    #[test]
    fn a_code_span_holds_no_markup() {
        assert_eq!(markdown_code("a-b/C.java"), "<code>a-b/C&#46;java</code>");
        assert_eq!(
            markdown_code("a\nb\u{1b}"),
            "<code>a&#92;nb&#92;u&#123;1b&#125;</code>"
        );
        let hostile =
            markdown_code("a|b/</code><img src=x>/[c](http://d)/`e`*_www.f$g$\\&lt;##[h]");
        let inside = hostile
            .strip_prefix("<code>")
            .and_then(|rest| rest.strip_suffix("</code>"))
            .unwrap();
        // All that is left of the punctuation is slashes and entities.
        assert!(
            inside
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || " /&#;".contains(c)),
            "{inside}"
        );
        assert!(!inside.contains("##"), "{inside}");
        assert_eq!(
            inside.matches('&').count(),
            inside.matches("&#").count(),
            "{inside}"
        );
    }
}
