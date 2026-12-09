//! The file walker over a real directory tree.

#![allow(clippy::unwrap_used, reason = "test crate")]

use std::fs;
use std::path::{Path, PathBuf};

use shorline_core::{WalkError, walk};

/// A fresh, empty directory under the target directory, named for the test.
fn fresh_tree(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    root
}

fn write(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

/// The listed files with forward slashes, so one expectation fits every platform.
fn files(root: &Path) -> Vec<String> {
    walk(root)
        .unwrap()
        .files
        .iter()
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .collect()
}

#[test]
fn it_lists_files_relative_and_sorted_and_skips_ignored_and_hidden_ones() {
    let root = fresh_tree("walk-ignores");
    write(&root, ".gitignore", "build/\n*.class\n");
    write(&root, "src/main/java/app/Main.java", "class Main {}\n");
    write(&root, "src/main/java/app/Keys.java", "class Keys {}\n");
    write(&root, "pom.xml", "<project/>\n");
    write(&root, "build/Generated.java", "class Generated {}\n");
    write(&root, "src/main/java/app/Main.class", "");
    write(&root, ".hidden/Secret.java", "class Secret {}\n");

    let listing = walk(&root).unwrap();

    assert_eq!(
        files(&root),
        [
            "pom.xml",
            "src/main/java/app/Keys.java",
            "src/main/java/app/Main.java",
        ]
    );
    assert_eq!(listing.skipped, []);
}

#[test]
fn ignore_files_apply_up_to_the_repository_root_and_no_further() {
    let outer = fresh_tree("walk-repository");
    write(&outer, ".gitignore", "*.java\n");
    fs::create_dir_all(outer.join("repo/.git")).unwrap();
    write(&outer, "repo/.gitignore", "*.class\n");
    write(&outer, "repo/module/Main.java", "class Main {}\n");
    write(&outer, "repo/module/Main.class", "");

    assert_eq!(files(&outer.join("repo/module")), ["Main.java"]);
}

#[test]
fn dot_ignore_files_do_not_apply_above_the_repository_or_inside_it() {
    let outer = fresh_tree("walk-dot-ignore");
    write(&outer, ".ignore", "*.java\n");
    fs::create_dir_all(outer.join("repo/.git")).unwrap();
    write(&outer, "repo/.ignore", "*.xml\n");
    write(&outer, "repo/Main.java", "class Main {}\n");
    write(&outer, "repo/pom.xml", "<project/>\n");

    assert_eq!(files(&outer.join("repo")), ["Main.java", "pom.xml"]);
}

#[test]
fn outside_a_repository_ignore_files_above_the_root_do_not_apply() {
    // The target directory sits inside this repository, so this tree goes
    // in the system's temporary directory, which sits inside none.
    let outer = std::env::temp_dir().join(format!("shorline-walk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&outer);
    write(&outer, ".gitignore", "*.java\n");
    write(&outer, "exported/.gitignore", "*.class\n");
    write(&outer, "exported/Main.java", "class Main {}\n");
    write(&outer, "exported/Main.class", "");

    let listed = files(&outer.join("exported"));
    fs::remove_dir_all(&outer).unwrap();

    assert_eq!(listed, ["Main.java"]);
}

#[test]
fn a_missing_root_is_an_error_that_names_it() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("walk-missing");
    let _ = fs::remove_dir_all(&root);

    let error = walk(&root).unwrap_err();

    assert!(matches!(error, WalkError::Root { .. }), "{error}");
    assert!(error.to_string().contains("walk-missing"), "{error}");
}

#[test]
fn a_file_as_the_root_is_an_error() {
    let root = fresh_tree("walk-file-root");
    write(&root, "pom.xml", "<project/>\n");

    let error = walk(&root.join("pom.xml")).unwrap_err();

    assert!(matches!(error, WalkError::NotADirectory { .. }), "{error}");
    assert!(error.to_string().contains("pom.xml"), "{error}");
}

#[cfg(unix)]
#[test]
fn a_root_that_cannot_be_listed_is_an_error() {
    use std::os::unix::fs::PermissionsExt;

    let root = fresh_tree("walk-locked-root");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o000)).unwrap();
    // A superuser reads the directory anyway, so there is nothing to observe.
    let enforced = fs::read_dir(&root).is_err();

    let listing = walk(&root);
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();

    if enforced {
        assert!(
            matches!(listing, Err(WalkError::Root { .. })),
            "{listing:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn an_unreadable_directory_is_skipped_and_reported() {
    use std::os::unix::fs::PermissionsExt;

    let root = fresh_tree("walk-unreadable");
    write(&root, "open/Main.java", "class Main {}\n");
    write(&root, "locked/Keys.java", "class Keys {}\n");
    let locked = root.join("locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    // A superuser reads the directory anyway, so there is nothing to observe.
    let enforced = fs::read_dir(&locked).is_err();

    let listing = walk(&root);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    let listing = listing.unwrap();

    if enforced {
        assert_eq!(listing.files, [Path::new("open/Main.java")]);
        assert_eq!(listing.skipped.len(), 1, "{:?}", listing.skipped);
        let skipped = &listing.skipped[0];
        assert_eq!(skipped.path.as_deref(), Some(Path::new("locked")));
        assert!(skipped.reason.contains("locked"), "{skipped:?}");
    }
}
