//! The SARIF file `scan` writes, against the official SARIF 2.1.0 schema.
//!
//! The schema under `schema/` is vendored, so the test needs no network.

#![allow(clippy::unwrap_used, reason = "test crate")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

/// What the official schema says is wrong with `document`; empty when it
/// is valid.
fn schema_errors(document: &Value) -> Vec<String> {
    let schema: Value =
        serde_json::from_str(include_str!("schema/sarif-schema-2.1.0.json")).unwrap();
    let validator = jsonschema::options()
        .offline()
        .should_validate_formats(true)
        .build(&schema)
        .unwrap();
    validator
        .iter_errors(document)
        .map(|error| format!("{}: {error}", error.instance_path()))
        .collect()
}

/// A fresh directory under the target directory that is a repository of
/// its own.
fn fresh_tree(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join(".git")).unwrap();
    root
}

/// The SARIF document of a scan of `root`.
fn scan(root: &Path) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(root)
        .args(["--sarif", "-"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn a_scan_with_results_of_both_verdicts_is_valid_sarif() {
    let root = fresh_tree("sarif-schema-results");
    // A directory and a curve whose names need escaping in the document.
    let directory = root.join("a b").join("100%#[x]");
    fs::create_dir_all(&directory).unwrap();
    fs::write(
        directory.join("Keys.java"),
        "class Keys {
             void a() throws Exception {
                 java.security.Signature.getInstance(\"SHA1withRSA\");
                 java.security.Signature.getInstance(\"SHA256withECDSA\");
                 java.security.MessageDigest.getInstance(\"MD5\");
                 javax.crypto.Cipher.getInstance(\"DESede/CBC/PKCS5Padding\");
                 javax.crypto.Cipher.getInstance(\"AES/GCM/NoPadding\");
                 javax.crypto.KeyAgreement.getInstance(\"ECDH\");
                 javax.net.ssl.SSLContext.getInstance(\"TLSv1\");
                 new java.security.spec.ECGenParameterSpec(\"[x](1){0}\\\\\");
             }
         }
",
    )
    .unwrap();

    let document = scan(&root);
    assert_eq!(schema_errors(&document), Vec::<String>::new());
    let results = document.pointer("/runs/0/results").unwrap();
    assert_eq!(results.as_array().unwrap().len(), 7, "{results:#}");
}

#[test]
fn a_scan_with_no_result_is_valid_sarif() {
    let root = fresh_tree("sarif-schema-empty");
    fs::write(root.join("Main.java"), "class Main {}\n").unwrap();

    let document = scan(&root);
    assert_eq!(schema_errors(&document), Vec::<String>::new());
    assert_eq!(
        document.pointer("/runs/0/results"),
        Some(&serde_json::json!([]))
    );
    let rules = document.pointer("/runs/0/tool/driver/rules").unwrap();
    assert_eq!(rules.as_array().unwrap().len(), 25);
}

#[test]
fn the_schema_rejects_what_is_not_sarif() {
    // The validator does check: a document without its required parts,
    // and one with a property the schema does not know, both fail.
    let errors = schema_errors(&serde_json::json!({ "version": "2.1.0" }));
    assert_ne!(errors, Vec::<String>::new());
    let root = fresh_tree("sarif-schema-broken");
    fs::write(root.join("Main.java"), "class Main {}\n").unwrap();
    let mut document = scan(&root);
    document
        .pointer_mut("/runs/0/tool/driver")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert("ruleCount".to_owned(), serde_json::json!(23));
    assert_ne!(schema_errors(&document), Vec::<String>::new());
}
