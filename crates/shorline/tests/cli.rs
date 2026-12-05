//! The `scan` command, run as a process.

#![allow(clippy::unwrap_used, reason = "test crate")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A fresh directory under the target directory, named for the test, holding one Java file.
fn fresh_tree(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("Main.java"), "class Main {}\n").unwrap();
    root
}

#[test]
fn scan_writes_a_cbom_to_standard_output() {
    let root = fresh_tree("cli-stdout");

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(&root)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let bom: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.6");
    assert_eq!(bom["metadata"]["component"]["name"], "cli-stdout");
    assert!(
        bom["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:")
    );
    assert!(
        stderr.contains("files scanned: 1, skipped: 0, findings: 0"),
        "{stderr}"
    );
}

#[test]
fn scan_reports_the_cryptography_in_java_files_and_reads_no_others() {
    let root = fresh_tree("cli-findings");
    let source = "package app;
                  
                  import java.security.Signature;
                  
                  class Signer {
                      Signature signer() throws Exception {
                          return Signature.getInstance(\"SHA256withRSA\");
                      }
                  }
";
    fs::create_dir_all(root.join("src/app")).unwrap();
    fs::write(root.join("src/app/Signer.java"), source).unwrap();
    // The same call in a file that is not Java is not a finding.
    fs::write(root.join("src/app/Signer.java.txt"), source).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(&root)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    // `Main.java` and `Signer.java`.
    assert!(
        stderr.contains("files scanned: 2, skipped: 0, findings: 1"),
        "{stderr}"
    );
    let bom: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let components = bom["components"].as_array().unwrap();
    assert_eq!(components.len(), 1, "{components:?}");
    assert_eq!(components[0]["name"], "SHA256withRSA");
    assert_eq!(
        components[0]["evidence"]["occurrences"],
        serde_json::json!([{
            "location": "src/app/Signer.java",
            "line": 7,
            "symbol": "Signature.getInstance",
            "additionalContext": "Signature.getInstance(\"SHA256withRSA\")",
        }])
    );
    assert_eq!(
        components[0]["properties"][0],
        serde_json::json!({ "name": "shorline:verdict", "value": "quantum-vulnerable" })
    );
}

#[test]
fn a_java_file_that_does_not_parse_is_scanned_with_a_warning() {
    let root = fresh_tree("cli-syntax-error");
    let source = "import javax.crypto.Cipher;
                  class Broken {
                      void a() throws Exception { Cipher.getInstance(\"AES\"); }
                      void b( { }
                  }
";
    fs::write(root.join("Broken.java"), source).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(&root)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("warning: Broken.java has syntax errors; findings in it may be incomplete"),
        "{stderr}"
    );
    assert!(
        stderr.contains("files scanned: 2, skipped: 0, findings: 1"),
        "{stderr}"
    );
}

#[test]
fn scan_writes_a_cbom_to_the_file_given() {
    let root = fresh_tree("cli-file");
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-file.cdx.json");
    let _ = fs::remove_file(&file);

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(&root)
        .arg("--output")
        .arg(&file)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "");
    let bom: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(bom["metadata"]["component"]["name"], "cli-file");
}

#[test]
fn a_cbom_written_into_the_tree_is_not_scanned_by_the_next_run() {
    let root = fresh_tree("cli-output-in-tree");
    let file = root.join("cbom.cdx.json");

    for _ in 0..2 {
        let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
            .arg("scan")
            .arg(&root)
            .arg("--output")
            .arg(&file)
            .output()
            .unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(
            stderr.contains("files scanned: 1, skipped: 0, findings: 0"),
            "{stderr}"
        );
    }
}

#[test]
fn the_timestamp_is_in_whole_seconds() {
    let root = fresh_tree("cli-timestamp");

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(&root)
        .output()
        .unwrap();

    let bom: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let timestamp = bom["metadata"]["timestamp"].as_str().unwrap();
    // `2026-12-03T10:00:00Z` is 20 characters; a fraction would make it longer.
    assert_eq!(timestamp.len(), 20, "{timestamp}");
    assert!(timestamp.ends_with('Z'), "{timestamp}");
}

#[test]
fn scan_of_a_file_fails_and_says_it_is_not_a_directory() {
    let root = fresh_tree("cli-file-path");

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(root.join("Main.java"))
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "");
    assert!(stderr.contains("is not a directory"), "{stderr}");
}

#[test]
fn scan_of_a_missing_directory_fails_and_names_it() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-missing");
    let _ = fs::remove_dir_all(&root);

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(&root)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("cli-missing"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn skipped_entries_are_counted_and_the_scan_still_succeeds() {
    use std::os::unix::fs::PermissionsExt;

    let root = fresh_tree("cli-skipped");
    fs::create_dir_all(root.join("locked")).unwrap();
    fs::write(root.join("locked/Keys.java"), "class Keys {}\n").unwrap();
    fs::write(root.join("Sealed.java"), "class Sealed {}\n").unwrap();
    let lock = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    lock(&root.join("locked"), 0o000).unwrap();
    lock(&root.join("Sealed.java"), 0o000).unwrap();
    // A superuser reads both anyway, so there is nothing to observe.
    let enforced = fs::read(root.join("Sealed.java")).is_err();

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(&root)
        .output()
        .unwrap();
    lock(&root.join("locked"), 0o755).unwrap();
    lock(&root.join("Sealed.java"), 0o644).unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let _: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    if enforced {
        assert!(
            stderr.contains("files scanned: 1, skipped: 2, findings: 0"),
            "{stderr}"
        );
    }
}
