//! Paths a user leaves out of the results.

use std::path::Path;

use ignore::Error;
use ignore::gitignore::{Gitignore, GitignoreBuilder};

/// A pattern that cannot be used.
#[derive(Debug, thiserror::Error)]
#[error("cannot use the pattern `{pattern}`: {reason}")]
#[non_exhaustive]
pub struct PatternError {
    /// The pattern as the user wrote it.
    pub pattern: String,
    /// What is wrong with it.
    pub reason: String,
}

/// Patterns for paths to leave out, written as in a `.gitignore` file at
/// the scan root.
///
/// As there, `test/` matches a directory of that name anywhere, a pattern
/// with a slash further left, such as `src/test/`, starts at the root, and
/// `**/src/test/` matches at any depth. A later pattern that starts with
/// `!` brings a path back, but not out of a directory that is left out.
/// Case counts on every platform.
#[derive(Debug, Clone)]
pub struct Exclude(Gitignore);

impl Exclude {
    /// Reads `patterns`, in order.
    ///
    /// # Errors
    ///
    /// Returns [`PatternError`] for the first pattern that cannot be read,
    /// or that is written like a path that no file in a scan has: one with
    /// a `.` or `..` in it or, on Windows, a drive or a backslash.
    pub fn new<P: AsRef<str>>(patterns: impl IntoIterator<Item = P>) -> Result<Self, PatternError> {
        let mut builder = GitignoreBuilder::new("");
        for pattern in patterns {
            let pattern = pattern.as_ref();
            let unusable = |reason: String| PatternError {
                pattern: pattern.to_owned(),
                reason,
            };
            if let Some(slip) = slip(pattern) {
                return Err(unusable(slip.to_owned()));
            }
            builder
                .add_line(None, &with_plain_braces(pattern))
                .map_err(|error| match error {
                    Error::Glob { err, .. } => unusable(err),
                    error => unusable(error.to_string()),
                })?;
        }
        builder.build().map(Self).map_err(|error| PatternError {
            pattern: String::new(),
            reason: error.to_string(),
        })
    }

    /// Whether the file `path`, relative to the scan root, is left out, by
    /// itself or with a directory it is in.
    #[must_use]
    pub fn matches_file(&self, path: &Path) -> bool {
        self.matches(path, false)
    }

    /// Whether the directory `path`, relative to the scan root, is left
    /// out, by itself or with a directory it is in. The root never is.
    #[must_use]
    pub fn matches_dir(&self, path: &Path) -> bool {
        self.matches(path, true)
    }

    fn matches(&self, path: &Path, is_dir: bool) -> bool {
        path.ancestors()
            // The last one is the root, as an empty path.
            .take_while(|entry| !entry.as_os_str().is_empty())
            .any(|entry| self.0.matched(entry, is_dir || entry != path).is_ignore())
    }
}

/// `pattern` with a backslash before each brace that has none.
///
/// To git a brace is a character like any other. The matcher would read
/// `{a,b}` as a choice.
fn with_plain_braces(pattern: &str) -> String {
    let mut plain = String::with_capacity(pattern.len());
    let mut escaped = false;
    for character in pattern.chars() {
        if matches!(character, '{' | '}') && !escaped {
            plain.push('\\');
        }
        plain.push(character);
        escaped = character == '\\' && !escaped;
    }
    plain
}

/// What is wrong with `pattern` if it is written like a path on the user's
/// machine. The syntax allows such a pattern, but it matches nothing.
fn slip(pattern: &str) -> Option<&'static str> {
    if pattern.starts_with('#') {
        // A comment.
        return None;
    }
    let path = pattern.strip_prefix('!').unwrap_or(pattern).trim_end();
    if cfg!(windows) && path.contains(':') {
        return Some("patterns start at the scanned directory, not at a drive");
    }
    // In a pattern, `\` only takes the meaning from the character after it.
    if cfg!(windows) && path.contains('\\') {
        return Some(r"write `/` between directories, not `\`");
    }
    path.split('/')
        .any(|part| matches!(part, "." | ".."))
        .then_some("patterns start at the scanned directory, with no `.` or `..`")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// Whether `patterns` leave out the file `path`, written with forward
    /// slashes and matched with the platform's own.
    fn excluded(patterns: &[&str], path: &str) -> bool {
        let path: PathBuf = path.split('/').collect();
        Exclude::new(patterns).unwrap().matches_file(&path)
    }

    #[test]
    fn no_patterns_leave_nothing_out() {
        assert!(!excluded(&[], "src/test/A.java"));
    }

    #[test]
    fn patterns_match_as_in_a_gitignore_at_the_root() {
        for (pattern, path, expected) in [
            ("test/", "core/src/test/java/A.java", true),
            ("test/", "src/test", false),
            ("src/test/", "src/test/java/A.java", true),
            ("src/test/", "core/src/test/java/A.java", false),
            ("**/src/test/", "src/test/java/A.java", true),
            ("**/src/test/", "core/src/test/java/A.java", true),
            ("**/src/test/", "core/src/testing/A.java", false),
            ("*Test.java", "core/ATest.java", true),
            ("/A.java", "core/A.java", false),
            ("Test/", "test/A.java", false),
            (".mvn/", ".mvn/A.java", true),
            ("..a/b...c", "..a/b...c", true),
            ("# ./a:b", "# ./a:b", false),
            ("", "A.java", false),
            ("{{app}}/", "{{app}}/A.java", true),
            ("{{app}}/", "app/A.java", false),
            ("{a,b}/", "a/A.java", false),
            ("a{", "b/a{", true),
        ] {
            assert_eq!(excluded(&[pattern], path), expected, "{pattern} {path}");
        }
    }

    #[test]
    fn a_later_pattern_brings_a_path_back_as_in_git() {
        for (patterns, path, expected) in [
            (
                &["*Test.java", "!KeepTest.java"][..],
                "a/KeepTest.java",
                false,
            ),
            (&["!KeepTest.java", "*Test.java"], "a/KeepTest.java", true),
            // Not out of a directory that is left out, in either order.
            (&["test/", "!Keep.java"], "test/Keep.java", true),
            (&["!Keep.java", "test/"], "test/Keep.java", true),
            // The directories above it have to come back first.
            (&["/*", "!/src/"], "src/a/A.java", false),
            (&["/*", "!/src/"], "lib/a/A.java", true),
        ] {
            assert_eq!(excluded(patterns, path), expected, "{patterns:?} {path}");
        }
    }

    #[test]
    fn a_directory_matches_by_itself_and_with_one_it_is_in() {
        let exclude = Exclude::new(["data/"]).unwrap();
        for (path, expected) in [("data", true), ("a/data/b", true), ("a", false)] {
            assert_eq!(exclude.matches_dir(Path::new(path)), expected, "{path}");
        }
        assert!(!exclude.matches_file(Path::new("data")));
        let all = Exclude::new(["*", "**"]).unwrap();
        assert!(!all.matches_dir(Path::new("")), "the root");
    }

    #[test]
    fn a_pattern_that_cannot_be_read_is_named() {
        let error = Exclude::new(["fine/", "{[z-a]"]).unwrap_err();
        assert_eq!(error.pattern, "{[z-a]");
        assert!(
            error
                .to_string()
                .starts_with("cannot use the pattern `{[z-a]`: invalid"),
            "{error}"
        );
    }

    #[test]
    fn a_brace_gets_a_backslash_unless_it_has_one() {
        for (pattern, plain) in [
            ("a{b}", r"a\{b\}"),
            (r"a\{b", r"a\{b"),
            (r"a\\{b", r"a\\\{b"),
            (r"\a{", r"\a\{"),
        ] {
            assert_eq!(with_plain_braces(pattern), plain, "{pattern}");
        }
    }

    #[test]
    fn a_pattern_written_like_a_path_is_an_error() {
        for pattern in [
            "./src/test/",
            "../app/src",
            "src/../test",
            "!./a",
            ".",
            ".. ",
        ] {
            let error = Exclude::new([pattern]).unwrap_err();
            assert_eq!(error.pattern, pattern);
            assert!(error.reason.contains("`.` or `..`"), "{error}");
        }
        for (pattern, reason) in [
            (r"C:\app\src\test", "drive"),
            ("C:/app/src/test", "drive"),
            (r"src\test", "write `/`"),
            (r"src\test\", "write `/`"),
            (r"src\*Test.java", "write `/`"),
        ] {
            let error = Exclude::new([pattern]).err();
            // Elsewhere a file name may hold both characters.
            assert_eq!(
                error.is_some_and(|error| error.reason.contains(reason)),
                cfg!(windows),
                "{pattern}"
            );
        }
    }
}
