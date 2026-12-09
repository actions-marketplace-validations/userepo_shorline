//! Lists the files of a tree to scan.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;

/// Why a tree could not be listed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WalkError {
    /// The root does not exist or cannot be read.
    #[error("cannot read {}", root.display())]
    Root {
        /// The root the walk was asked to start from.
        root: PathBuf,
        /// Why it could not be read.
        #[source]
        source: io::Error,
    },
    /// The root exists but is a file, not a directory.
    #[error("{} is not a directory", root.display())]
    NotADirectory {
        /// The root the walk was asked to start from.
        root: PathBuf,
    },
}

/// The files of a tree, and what the walk had to leave out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Listing {
    /// The files, relative to the root and sorted.
    pub files: Vec<PathBuf>,
    /// The entries that could not be read.
    pub skipped: Vec<Skipped>,
}

/// An entry of a tree that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Skipped {
    /// The entry, relative to the root; `None` where the system does not
    /// say which one it is.
    pub path: Option<PathBuf>,
    /// Why it could not be read, with its path where that is known.
    pub reason: String,
}

/// Lists the files under the directory `root`, skipping what `.gitignore` excludes.
///
/// Hidden files and directories are skipped. An entry that cannot be read
/// is left out and reported in [`Listing::skipped`]; it does not stop the walk.
///
/// Only ignore files that belong to the tree decide what is skipped, so
/// the same tree lists the same on every machine:
///
/// - `.gitignore` files under `root` always apply, in a git checkout or not.
/// - `.gitignore` files above `root` apply up to the root of the repository
///   that contains it. Outside a repository, none above `root` apply.
/// - The user's global ignore file and `.git/info/exclude` never apply.
/// - `.ignore` files, which some search tools read, never apply.
///
/// # Errors
///
/// Returns [`WalkError`] when `root` cannot be read or is not a directory.
pub fn walk(root: &Path) -> Result<Listing, WalkError> {
    let unreadable = |source| WalkError::Root {
        root: root.to_path_buf(),
        source,
    };
    if !fs::metadata(root).map_err(unreadable)?.is_dir() {
        return Err(WalkError::NotADirectory {
            root: root.to_path_buf(),
        });
    }
    // The walker would report a root it cannot list as one more skipped entry.
    fs::read_dir(root).map_err(unreadable)?;

    // The walker stops at a repository's root only when it is told to look
    // for one; told not to, it reads every ignore file up to the drive's root.
    let in_repository = inside_repository(root);
    let mut listing = Listing::default();
    let entries = WalkBuilder::new(root)
        .require_git(in_repository)
        .parents(in_repository)
        .git_global(false)
        .git_exclude(false)
        // The walker reads `.ignore` files from every directory above the
        // root and does not stop at a repository's root for them.
        .ignore(false)
        .build();
    for entry in entries {
        match entry {
            Ok(entry) => {
                if entry.file_type().is_some_and(|kind| kind.is_file()) {
                    listing.files.push(relative_to(root, entry.path()));
                }
            }
            Err(error) => listing.skipped.push(Skipped {
                path: match &error {
                    ignore::Error::WithPath { path, .. } => Some(relative_to(root, path)),
                    _ => None,
                },
                reason: error.to_string(),
            }),
        }
    }
    listing.files.sort();
    Ok(listing)
}

/// `path`, which the walk found under `root`, relative to `root`.
fn relative_to(root: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(root).unwrap_or(path).to_path_buf()
}

/// Whether `root` or a directory above it holds a git repository.
///
/// A root that cannot be resolved counts as outside one, which leaves the
/// ignore files above it out of the walk.
fn inside_repository(root: &Path) -> bool {
    root.canonicalize().is_ok_and(|full| {
        full.ancestors()
            .any(|directory| directory.join(".git").exists())
    })
}
