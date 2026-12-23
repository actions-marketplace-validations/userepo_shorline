//! The `scan` command, run as a process.

#![allow(clippy::unwrap_used, reason = "test crate")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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
        .args(["scan", "--cbom", "-"])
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
        .args(["scan", "--cbom", "-"])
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
        .args(["scan", "--cbom", "-"])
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
fn scan_reports_the_crypto_libraries_poms_declare() {
    let root = fresh_tree("cli-maven");
    fs::write(
        root.join("pom.xml"),
        "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">
           <groupId>org.harborline</groupId>
           <artifactId>harbor-parent</artifactId>
           <version>2.0</version>
           <properties><bc.version>1.86</bc.version></properties>
           <dependencyManagement><dependencies>
             <dependency>
               <groupId>org.bouncycastle</groupId>
               <artifactId>bcprov-jdk18on</artifactId>
               <version>${bc.version}</version>
             </dependency>
           </dependencies></dependencyManagement>
         </project>
",
    )
    .unwrap();
    fs::create_dir_all(root.join("ledger")).unwrap();
    fs::write(
        root.join("ledger/pom.xml"),
        "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">
           <parent>
             <groupId>org.harborline</groupId>
             <artifactId>harbor-parent</artifactId>
             <version>2.0</version>
           </parent>
           <artifactId>ledger</artifactId>
           <dependencies>
             <dependency>
               <groupId>org.bouncycastle</groupId>
               <artifactId>bcprov-jdk18on</artifactId>
             </dependency>
             <dependency>
               <groupId>org.harborline</groupId>
               <artifactId>harbor-parent</artifactId>
             </dependency>
           </dependencies>
         </project>
",
    )
    .unwrap();
    // Neither is read: a POM that is not XML, and one over the size limit.
    fs::create_dir_all(root.join("broken")).unwrap();
    fs::write(root.join("broken/pom.xml"), "<project>").unwrap();
    fs::create_dir_all(root.join("huge")).unwrap();
    let mut huge = b"<project>".to_vec();
    huge.resize(4 * 1024 * 1024 + 1, b' ');
    fs::write(root.join("huge/pom.xml"), huge).unwrap();
    // Only files named `pom.xml` are POMs.
    fs::write(root.join("settings.xml"), "<settings/>").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .args(["scan", "--cbom", "-"])
        .arg(&root)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("warning: "))
        .collect();
    assert_eq!(warnings.len(), 2, "{stderr}");
    assert!(
        warnings[0].starts_with("warning: skipped broken"),
        "{stderr}"
    );
    assert!(warnings[0].contains("not readable as XML"), "{stderr}");
    assert!(warnings[1].starts_with("warning: skipped huge"), "{stderr}");
    assert!(
        warnings[1].contains("larger than the 4194304-byte limit"),
        "{stderr}"
    );
    // `Main.java` and the two POMs that parse.
    assert!(
        stderr.contains("files scanned: 3, skipped: 2, findings: 1"),
        "{stderr}"
    );
    let bom: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let components = bom["components"].as_array().unwrap();
    assert_eq!(components.len(), 1, "{components:?}");
    assert_eq!(
        components[0]["bom-ref"],
        "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.86"
    );
    assert_eq!(
        components[0]["evidence"]["occurrences"],
        serde_json::json!([{
            "location": "ledger/pom.xml",
            "line": 9,
            "symbol": "org.bouncycastle:bcprov-jdk18on",
        }])
    );
}

#[test]
fn scan_reports_the_crypto_libraries_gradle_files_name() {
    let root = fresh_tree("cli-gradle");
    fs::write(root.join("build.gradle"), "ext.bcVersion = '1.86'\n").unwrap();
    fs::create_dir_all(root.join("app")).unwrap();
    fs::write(
        root.join("app/build.gradle.kts"),
        "dependencies {\n    implementation(\"org.bouncycastle:bcprov-jdk18on:$bcVersion\")\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("app/gradle.lockfile"),
        "org.bouncycastle:bcprov-jdk18on:1.86=compileClasspath,runtimeClasspath\n\
         org.bouncycastle:bcutil-jdk18on:1.86=runtimeClasspath\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("gradle")).unwrap();
    fs::write(
        root.join("gradle/libs.versions.toml"),
        "[libraries]\nbcpkix = \"org.bouncycastle:bcpkix-jdk18on:1.86\"\n",
    )
    .unwrap();
    // Neither is read: a catalog that is not TOML, and a script that is
    // not UTF-8.
    fs::write(root.join("gradle/broken.versions.toml"), "[libraries").unwrap();
    fs::create_dir_all(root.join("legacy")).unwrap();
    fs::write(
        root.join("legacy/build.gradle"),
        b"// Fran\xe7ois\napi 'org.bouncycastle:bctls-jdk18on:1.86'\n",
    )
    .unwrap();
    // The build's own plugins: not a Gradle file Shorline reads.
    fs::write(
        root.join("buildscript-gradle.lockfile"),
        "org.bouncycastle:bcpg-jdk18on:1.86=classpath\n",
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .args(["scan", "--cbom", "-"])
        .arg(&root)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("warning: "))
        .collect();
    assert_eq!(warnings.len(), 2, "{stderr}");
    assert!(
        warnings[0].contains("broken.versions.toml: not readable as a version catalog"),
        "{stderr}"
    );
    assert!(
        warnings[1].contains("build.gradle: not UTF-8 text"),
        "{stderr}"
    );
    // `Main.java`, the two scripts, the lockfile and the catalog; one
    // declaration, two lockfile lines and one catalog entry.
    assert!(
        stderr.contains("files scanned: 5, skipped: 2, findings: 4"),
        "{stderr}"
    );
    let bom: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let refs: Vec<&str> = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|component| component["bom-ref"].as_str().unwrap())
        .collect();
    assert_eq!(
        refs,
        [
            "pkg:maven/org.bouncycastle/bcpkix-jdk18on@1.86",
            "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.86",
            "pkg:maven/org.bouncycastle/bcutil-jdk18on@1.86",
        ]
    );
    let bcprov = &bom["components"][1];
    assert_eq!(
        bcprov["evidence"]["occurrences"],
        serde_json::json!([
            {
                "location": "app/build.gradle.kts",
                "line": 2,
                "symbol": "org.bouncycastle:bcprov-jdk18on:$bcVersion",
            },
            {
                "location": "app/gradle.lockfile",
                "line": 1,
                "symbol": "org.bouncycastle:bcprov-jdk18on:1.86",
            },
        ])
    );
    let scopes: Vec<&str> = bcprov["properties"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|property| property["name"] == "shorline:scope")
        .map(|property| property["value"].as_str().unwrap())
        .collect();
    assert_eq!(
        scopes,
        ["compileClasspath", "implementation", "runtimeClasspath"]
    );
}

#[test]
fn a_gradle_file_that_is_skipped_still_ends_its_build() {
    let root = fresh_tree("cli-gradle-skipped");
    fs::write(root.join("build.gradle"), "ext.bcVersion = '1.60'\n").unwrap();
    fs::create_dir_all(root.join("samples/demo/app")).unwrap();
    // Not UTF-8, so not read; the build under it is still its own.
    fs::write(
        root.join("samples/demo/settings.gradle"),
        b"// Fran\xe7ois\nrootProject.name = 'demo'\n",
    )
    .unwrap();
    fs::write(
        root.join("samples/demo/app/build.gradle"),
        "dependencies { api \"org.bouncycastle:bcprov-jdk18on:$bcVersion\" }\n",
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .args(["scan", "--cbom", "-"])
        .arg(&root)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.contains("settings.gradle: not UTF-8 text"),
        "{stderr}"
    );
    assert!(
        stderr.contains("files scanned: 3, skipped: 1, findings: 1"),
        "{stderr}"
    );
    let bom: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let refs: Vec<&str> = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|component| component["bom-ref"].as_str().unwrap())
        .collect();
    // No version: the outer build's 1.60 is not this build's.
    assert_eq!(refs, ["pkg:maven/org.bouncycastle/bcprov-jdk18on"]);
}

/// Scans `root` on `threads` threads: its CBOM, without what changes on
/// every run, and its standard error.
fn scan_on(root: &Path, threads: usize) -> (serde_json::Value, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .args(["scan", "--cbom", "-"])
        .arg(root)
        .env("RAYON_NUM_THREADS", threads.to_string())
        .output()
        .unwrap();
    comparable(&output)
}

/// What a scan that passed wrote: its CBOM, without what changes on every
/// run, and its standard error.
fn comparable(output: &Output) -> (serde_json::Value, String) {
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{stderr}");
    let mut bom: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let serial = bom.as_object_mut().unwrap().remove("serialNumber");
    assert!(serial.is_some());
    let timestamp = bom
        .pointer_mut("/metadata")
        .and_then(serde_json::Value::as_object_mut)
        .unwrap()
        .remove("timestamp");
    assert!(timestamp.is_some());
    (bom, stderr)
}

#[test]
fn one_thread_and_many_give_the_same_output() {
    let root = fresh_tree("cli-threads");
    let algorithms = ["AES/GCM/NoPadding", "DES", "RC4", "AES/CBC/PKCS5Padding"];
    for index in 0..240_usize {
        let algorithm = algorithms.get(index % algorithms.len()).unwrap();
        // Every seventh file does not parse, so warnings come from all over the tree.
        let tail = if index % 7 == 0 { "void b( { }" } else { "" };
        let directory = root.join(format!("module{}", index % 5));
        fs::create_dir_all(&directory).unwrap();
        fs::write(
            directory.join(format!("Crypto{index}.java")),
            format!(
                "import javax.crypto.Cipher;\n\
                 class Crypto{index} {{\n\
                 \x20   void a() throws Exception {{ Cipher.getInstance(\"{algorithm}\"); }}\n\
                 \x20   {tail}\n\
                 }}\n"
            ),
        )
        .unwrap();
    }

    let (one_bom, one_stderr) = scan_on(&root, 1);
    assert!(
        one_stderr.contains("files scanned: 241, skipped: 0, findings: 240"),
        "{one_stderr}"
    );
    // The warnings come in path order.
    let warned: Vec<&str> = one_stderr
        .lines()
        .filter_map(|line| line.strip_prefix("warning: "))
        .filter_map(|line| line.split_once(" has syntax errors").map(|(path, _)| path))
        .collect();
    assert_eq!(warned.len(), 35);
    let mut sorted = warned.clone();
    sorted.sort_unstable();
    assert_eq!(warned, sorted);

    for _ in 0..3 {
        let (many_bom, many_stderr) = scan_on(&root, 8);
        assert_eq!(many_stderr, one_stderr);
        assert_eq!(many_bom, one_bom);
    }
}

/// A stack size no system can map, 2^60 bytes, leaves the scan no thread
/// to start, as a limit on processes would. It applies only to threads
/// started without a stack size of their own: give the pool one, and this
/// test passes without its fallback ever running.
#[test]
fn a_scan_that_can_start_no_thread_gives_the_same_output() {
    let root = fresh_tree("cli-no-threads");
    for (name, tail) in [("Plain", ""), ("Broken", "void b( { }")] {
        fs::write(
            root.join(format!("{name}.java")),
            format!(
                "import javax.crypto.Cipher;\n\
                 class {name} {{\n\
                 \x20   void a() throws Exception {{ Cipher.getInstance(\"DES\"); }}\n\
                 \x20   {tail}\n\
                 }}\n"
            ),
        )
        .unwrap();
    }

    let starved = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .args(["scan", "--cbom", "-"])
        .arg(&root)
        .env("RUST_MIN_STACK", (1_u64 << 60).to_string())
        .output()
        .unwrap();

    let (bom, stderr) = comparable(&starved);
    assert!(
        stderr.contains("files scanned: 3, skipped: 0, findings: 2"),
        "{stderr}"
    );
    let (free_bom, free_stderr) = scan_on(&root, 8);
    assert_eq!(stderr, free_stderr);
    assert_eq!(bom, free_bom);
}

#[test]
fn scan_writes_a_cbom_to_the_file_given() {
    let root = fresh_tree("cli-file");
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-file.cdx.json");
    let _ = fs::remove_file(&file);

    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(&root)
        .arg("--cbom")
        .arg(&file)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The table still goes to standard output.
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "Found no call to a quantum-vulnerable, weak or unknown algorithm.\n"
    );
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
            .arg("--cbom")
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
        .args(["scan", "--cbom", "-"])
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
    assert_eq!(output.status.code(), Some(2));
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

    assert_eq!(output.status.code(), Some(2));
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
        .args(["scan", "--cbom", "-"])
        .arg(&root)
        .output()
        .unwrap();
    let excluded = run(
        &root,
        &[
            "--fail-on-skipped",
            "--exclude",
            "locked/",
            "--exclude",
            "Sealed.java",
        ],
    );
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
        let (code, _, stderr) = excluded;
        assert_eq!(code, Some(0), "{stderr}");
        assert_eq!(stderr, "files scanned: 1, skipped: 0, findings: 0\n");
    }
}

/// Runs `shorline scan` on `root` with `options`: the exit code, standard
/// output and standard error.
fn run(root: &Path, options: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(root)
        .args(options)
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

/// A tree with an RSA call in its main code, an MD5 call in its test code,
/// and a POM that does not parse in its test data.
fn gated_tree(name: &str) -> PathBuf {
    let root = fresh_tree(name);
    let write = |path: &str, text: &str| {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    write(
        "app/src/main/java/Keys.java",
        "class Keys { Object a() throws Exception { return java.security.KeyFactory.getInstance(\"RSA\"); } }\n",
    );
    write(
        "app/src/test/java/SumTest.java",
        "class SumTest { Object a() throws Exception { return java.security.MessageDigest.getInstance(\"MD5\"); } }\n",
    );
    write("app/src/test/resources/pom.xml", "<project>");
    root
}

#[test]
fn scan_prints_a_table_and_passes_with_no_gate() {
    let root = gated_tree("cli-table");
    let (code, stdout, stderr) = run(&root, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "\
VERDICT             ALGORITHM  USES  FIRST SEEN
weak-now            MD5           1  app/src/test/java/SumTest.java:1
quantum-vulnerable  RSA           1  app/src/main/java/Keys.java:1
"
    );
    assert!(
        stderr.ends_with("files scanned: 3, skipped: 1, findings: 2\n"),
        "{stderr}"
    );
}

#[test]
fn the_gate_fails_on_its_verdict_or_a_worse_one() {
    let root = gated_tree("cli-gate");
    for (options, code, failure) in [
        (
            &["--fail-on", "weak-now"][..],
            1,
            "failed: 1 weak-now use (--fail-on weak-now)\n",
        ),
        (
            &["--fail-on", "quantum-vulnerable"],
            1,
            "failed: 2 quantum-vulnerable or weak-now uses (--fail-on quantum-vulnerable)\n",
        ),
        (
            &["--fail-on-skipped"],
            1,
            "failed: 1 file or directory skipped (--fail-on-skipped)\n",
        ),
        (
            &["--fail-on", "weak-now", "--exclude", "**/src/test/"],
            0,
            "files scanned: 2, skipped: 0, findings: 1\n",
        ),
        (
            &["--fail-on-skipped", "--exclude", "**/src/test/"],
            0,
            "files scanned: 2, skipped: 0, findings: 1\n",
        ),
        (
            &["--fail-on", "quantum-vulnerable", "--exclude", "test/"],
            1,
            "failed: 1 quantum-vulnerable or weak-now use (--fail-on quantum-vulnerable)\n",
        ),
    ] {
        let (found, _, stderr) = run(&root, options);
        assert_eq!(found, Some(code), "{options:?}: {stderr}");
        assert!(stderr.ends_with(failure), "{options:?}: {stderr}");
    }
}

#[test]
fn a_scan_the_gate_fails_still_writes_every_output() {
    let root = gated_tree("cli-gate-outputs");
    let cbom = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-gate-outputs.cdx.json");
    let _ = fs::remove_file(&cbom);
    let options = [
        "--fail-on",
        "weak-now",
        "--cbom",
        cbom.to_str().unwrap(),
        "--markdown",
        "-",
    ];
    let (code, stdout, stderr) = run(&root, &options);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stdout.starts_with("## Shorline\n\n**Failed:** 1 weak-now use (--fail-on weak-now).\n"),
        "{stdout}"
    );
    assert!(
        stdout.ends_with("\nFiles scanned: 3, skipped: 1.\n"),
        "{stdout}"
    );
    // The table gives way to the output that takes its place.
    assert!(!stdout.contains("FIRST SEEN"), "{stdout}");
    let bom: serde_json::Value = serde_json::from_slice(&fs::read(&cbom).unwrap()).unwrap();
    assert_eq!(bom["components"].as_array().unwrap().len(), 2);
}

/// Writes a CBOM of `root` to a file named for the test, to serve as a
/// baseline, and returns its path.
fn baseline_of(root: &Path, name: &str) -> PathBuf {
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.cdx.json"));
    let (code, _, stderr) = run(root, &["--cbom", file.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
    file
}

/// A class with an RSA call on each line after the first.
fn rsa_calls(calls: usize) -> String {
    let call =
        " Object a() throws Exception { return java.security.KeyFactory.getInstance(\"RSA\"); }\n";
    format!("class Keys {{\n{}}}\n", call.repeat(calls))
}

#[test]
fn with_a_baseline_the_gate_fails_only_on_new_uses() {
    let root = gated_tree("cli-baseline");
    let keys = root.join("app/src/main/java/Keys.java");
    fs::write(&keys, rsa_calls(1)).unwrap();
    let baseline = baseline_of(&root, "cli-baseline");
    let gate = [
        "--fail-on",
        "quantum-vulnerable",
        "--baseline",
        baseline.to_str().unwrap(),
    ];

    let (code, stdout, stderr) = run(&root, &[&gate[..], &["--markdown", "-"]].concat());
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("the baseline is from"), "{stderr}");
    // A run the baseline lets pass says so, on both.
    assert!(
        stderr.ends_with("\nnothing is new since the baseline\n"),
        "{stderr}"
    );
    assert!(
        stdout.starts_with("## Shorline\n\nNothing is new since the baseline.\n\n| Verdict"),
        "{stdout}"
    );

    // The call moves down two lines.
    fs::write(&keys, format!("\n\n{}", rsa_calls(1))).unwrap();
    let (code, _, stderr) = run(&root, &gate);
    assert_eq!(code, Some(0), "{stderr}");

    // A second call in the same file fails, and only it counts.
    fs::write(&keys, rsa_calls(2)).unwrap();
    let (code, stdout, stderr) = run(&root, &[&gate[..], &["--markdown", "-"]].concat());
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.ends_with(
            "new since the baseline: app/src/main/java/Keys.java: RSA through \
             KeyFactory.getInstance, 2 uses where the baseline has 1, on lines 2 and 3\n\
             failed: 1 new quantum-vulnerable or weak-now use (--fail-on quantum-vulnerable, \
             --baseline)\n"
        ),
        "{stderr}"
    );
    assert!(
        stdout.starts_with(
            "## Shorline\n\n\
             **Failed:** 1 new quantum-vulnerable or weak-now use (--fail-on quantum-vulnerable, \
             --baseline).\n\n\
             New since the baseline:\n\n\
             - <code>app/src/main/java/Keys&#46;java</code>: <code>RSA</code> through \
             <code>KeyFactory&#46;getInstance</code>, 2 uses where the baseline has 1, on lines 2 \
             and 3\n\n| Verdict |"
        ),
        "{stdout}"
    );

    // A renamed file is new, all of it.
    fs::rename(&keys, root.join("app/src/main/java/KeyStore.java")).unwrap();
    let (code, _, stderr) = run(&root, &gate);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.ends_with(
            "failed: 2 new quantum-vulnerable or weak-now uses (--fail-on quantum-vulnerable, \
             --baseline)\n"
        ),
        "{stderr}"
    );

    // With fewer uses than the baseline lists, nothing is new, and the
    // use removed is told.
    fs::remove_file(root.join("app/src/main/java/KeyStore.java")).unwrap();
    let (code, _, stderr) = run(&root, &gate);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.ends_with(
            "\nnothing is new since the baseline\n\
             the baseline lists 1 use the code no longer has: a new use in the place of each \
             passes until the baseline is written again\n"
        ),
        "{stderr}"
    );
}

#[test]
fn a_use_the_baseline_lists_with_a_milder_verdict_fails_the_gate() {
    let root = fresh_tree("cli-baseline-milder");
    fs::write(root.join("Keys.java"), rsa_calls(2)).unwrap();
    let baseline = baseline_of(&root, "cli-baseline-milder");
    let path = baseline.to_str().unwrap();
    let listed = fs::read_to_string(&baseline).unwrap();
    let gate = ["--fail-on", "quantum-vulnerable", "--baseline", path];

    // As an earlier version would have listed it, had it not known that a
    // quantum computer breaks RSA.
    let verdict = |name: &str| format!("\"value\": \"{name}\"");
    assert_eq!(
        listed.matches(&verdict("quantum-vulnerable")).count(),
        1,
        "{listed}"
    );
    let milder = listed.replace(&verdict("quantum-vulnerable"), &verdict("unknown"));
    fs::write(&baseline, milder).unwrap();
    let (code, stdout, stderr) = run(&root, &[&gate[..], &["--markdown", "-"]].concat());
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.ends_with(
            "\nnew since the baseline: Keys.java: RSA through KeyFactory.getInstance, 2 uses \
             where the baseline has 2 with a milder verdict, on lines 2 and 3\n\
             failed: 2 new quantum-vulnerable or weak-now uses (--fail-on quantum-vulnerable, \
             --baseline)\n"
        ),
        "{stderr}"
    );
    assert!(
        stdout
            .contains("2 uses where the baseline has 2 with a milder verdict, on lines 2 and 3\n"),
        "{stdout}"
    );
    // A gate at a level the use is under passes it.
    let (code, _, stderr) = run(&root, &["--fail-on", "weak-now", "--baseline", path]);
    assert_eq!(code, Some(0), "{stderr}");

    // One listed with a verdict this version does not know is new too.
    let unrated = listed.replace(&verdict("quantum-vulnerable"), &verdict("critical"));
    fs::write(&baseline, unrated).unwrap();
    let (code, _, stderr) = run(&root, &gate);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains(
            "2 uses where the baseline has 2 with no verdict this version of Shorline knows, on \
             lines 2 and 3\n"
        ),
        "{stderr}"
    );

    // One listed with a worse verdict passes.
    let worse = listed.replace(&verdict("quantum-vulnerable"), &verdict("weak-now"));
    fs::write(&baseline, worse).unwrap();
    let (code, _, stderr) = run(&root, &gate);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.ends_with("\nnothing is new since the baseline\n"),
        "{stderr}"
    );
}

#[test]
fn standard_error_names_the_first_places_with_new_uses() {
    let root = gated_tree("cli-baseline-many");
    let baseline = baseline_of(&root, "cli-baseline-many");
    for index in 0..=100 {
        let file = root.join(format!("app/src/main/java/Keys{index:03}.java"));
        fs::write(file, rsa_calls(1)).unwrap();
    }
    let gate = [
        "--fail-on",
        "quantum-vulnerable",
        "--baseline",
        baseline.to_str().unwrap(),
    ];
    let (code, _, stderr) = run(&root, &gate);
    assert_eq!(code, Some(1), "{stderr}");
    let named = stderr
        .lines()
        .filter(|line| line.starts_with("new since the baseline: app/"))
        .count();
    assert_eq!(named, 100, "{stderr}");
    assert!(
        stderr.ends_with(
            "Keys099.java: RSA through KeyFactory.getInstance, 1 use where the baseline has \
             none, on line 2\n\
             new since the baseline: 1 more place not shown\n\
             failed: 101 new quantum-vulnerable or weak-now uses (--fail-on quantum-vulnerable, \
             --baseline)\n"
        ),
        "{stderr}"
    );
}

#[test]
fn a_removed_name_constant_no_call_uses_is_no_leftover_use() {
    let root = fresh_tree("cli-baseline-constant");
    let names = root.join("Names.java");
    let keys = root.join("Keys.java");
    // A constant of DSA, which no call uses, beside a call of RSA.
    fs::write(
        &names,
        "class Names {\n    static final String KEYS = \"DSA\";\n}\n",
    )
    .unwrap();
    fs::write(&keys, rsa_calls(1)).unwrap();
    let baseline = baseline_of(&root, "cli-baseline-constant");
    let bom: serde_json::Value = serde_json::from_slice(&fs::read(&baseline).unwrap()).unwrap();
    // The analyzer gave the constant the rule a baseline knows it by.
    assert!(
        bom.to_string()
            .contains(r#"{"name":"shorline:rule","value":"java/name-constant"}"#),
        "{bom}"
    );
    let gate = [
        "--fail-on",
        "quantum-vulnerable",
        "--baseline",
        baseline.to_str().unwrap(),
    ];

    fs::remove_file(&names).unwrap();
    let (code, _, stderr) = run(&root, &gate);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.ends_with("\nnothing is new since the baseline\n"),
        "{stderr}"
    );

    // The call removed is a leftover use.
    fs::remove_file(&keys).unwrap();
    let (code, _, stderr) = run(&root, &gate);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.ends_with("\nthe baseline lists 1 use the code no longer has: a new use in the place of each passes until the baseline is written again\n"),
        "{stderr}"
    );
}

#[test]
fn a_baseline_needs_the_gate_and_must_be_a_cbom_of_shorline() {
    let root = gated_tree("cli-baseline-bad");
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let not_json = dir.join("cli-baseline-bad.txt");
    fs::write(&not_json, "not json").unwrap();
    let other = dir.join("cli-baseline-other.json");
    fs::write(
        &other,
        r#"{"bomFormat": "CycloneDX", "metadata": {"tools": {"components": [{"name": "cdxgen"}]}}}"#,
    )
    .unwrap();
    let missing = dir.join("cli-baseline-missing.json");
    let _ = fs::remove_file(&missing);
    let good = baseline_of(&root, "cli-baseline-good");
    let markdown = root.join("summary.md");
    for (options, message) in [
        (vec!["--baseline", good.to_str().unwrap()], "--fail-on"),
        (
            vec![
                "--fail-on",
                "weak-now",
                "--baseline",
                not_json.to_str().unwrap(),
            ],
            "it is not JSON",
        ),
        (
            vec![
                "--fail-on",
                "weak-now",
                "--baseline",
                other.to_str().unwrap(),
            ],
            "no tool in it is named shorline",
        ),
        (
            vec![
                "--fail-on",
                "weak-now",
                "--baseline",
                missing.to_str().unwrap(),
            ],
            "reading the baseline",
        ),
    ] {
        let options = [&options[..], &["--markdown", markdown.to_str().unwrap()]].concat();
        let (code, stdout, stderr) = run(&root, &options);
        assert_eq!(code, Some(2), "{options:?}: {stderr}");
        assert_eq!(stdout, "", "{options:?}");
        assert!(stderr.contains(message), "{options:?}: {stderr}");
        assert!(!markdown.exists(), "{options:?}");
    }
}

#[test]
fn no_output_but_the_cbom_may_write_over_the_baseline() {
    let root = gated_tree("cli-baseline-overwrite");
    let baseline = baseline_of(&root, "cli-baseline-overwrite");
    let before = fs::read(&baseline).unwrap();
    // The same file by another name.
    let other_name = baseline
        .parent()
        .unwrap()
        .join(".")
        .join(baseline.file_name().unwrap());
    let path = baseline.to_str().unwrap();
    for (option, target) in [
        ("--markdown", path),
        ("--sarif", path),
        ("--sarif", other_name.to_str().unwrap()),
    ] {
        let options = ["--fail-on", "weak-now", "--baseline", path, option, target];
        let (code, _, stderr) = run(&root, &options);
        assert_eq!(code, Some(2), "{options:?}: {stderr}");
        assert!(
            stderr.contains(&format!("{option} would write over the baseline")),
            "{options:?}: {stderr}"
        );
        assert_eq!(fs::read(&baseline).unwrap(), before, "{options:?}");
    }
    let options = [
        "--fail-on",
        "weak-now",
        "--baseline",
        path,
        "--markdown",
        "-",
    ];
    // Standard output is no file: the run goes ahead, and passes.
    let (code, _, stderr) = run(&root, &options);
    assert_eq!(code, Some(0), "{stderr}");
}

#[test]
fn a_baseline_of_another_version_warns_and_can_be_written_again_in_one_run() {
    let root = gated_tree("cli-baseline-version");
    let baseline = baseline_of(&root, "cli-baseline-version");
    let mut bom: serde_json::Value = serde_json::from_slice(&fs::read(&baseline).unwrap()).unwrap();
    bom["metadata"]["tools"]["components"][0]["version"] = "0.0.1".into();
    fs::write(&baseline, serde_json::to_vec(&bom).unwrap()).unwrap();

    let path = baseline.to_str().unwrap();
    let options = ["--fail-on", "weak-now", "--baseline", path, "--cbom", path];
    let (code, _, stderr) = run(&root, &options);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.starts_with(&format!(
            "warning: the baseline is from Shorline 0.0.1, not {}: a call read only now, a name \
             that changed or a verdict that got worse makes an old use new, so look at what is \
             new, then write the baseline again",
            env!("CARGO_PKG_VERSION")
        )),
        "{stderr}"
    );
    // The run read the baseline before it wrote the CBOM over it.
    let (code, _, stderr) = run(&root, &options);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("the baseline is from"), "{stderr}");
}

#[test]
fn an_excluded_file_still_sets_the_versions_of_others() {
    let root = fresh_tree("cli-exclude-version");
    fs::write(
        root.join("build.gradle"),
        "ext.bcVersion = '1.86'\napi \"org.bouncycastle:bcutil-jdk18on:$bcVersion\"\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("app")).unwrap();
    fs::write(
        root.join("app/build.gradle"),
        "api \"org.bouncycastle:bcprov-jdk18on:$bcVersion\"\n",
    )
    .unwrap();
    let (code, stdout, stderr) = run(&root, &["--exclude", "/build.gradle", "--cbom", "-"]);
    assert_eq!(code, Some(0), "{stderr}");
    let bom: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let components = bom["components"].as_array().unwrap();
    assert_eq!(components.len(), 1, "{components:?}");
    assert_eq!(
        components[0]["bom-ref"],
        "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.86"
    );
}

#[test]
fn options_that_cannot_work_are_errors_and_write_nothing() {
    let root = gated_tree("cli-bad-options");
    let file = root.join("out.txt");
    let file = file.to_str().unwrap();
    for (options, message) in [
        (
            &["--cbom", "-", "--markdown", "-"][..],
            "--cbom and --markdown would both write to standard output",
        ),
        (
            &["--cbom", file, "--markdown", file],
            "--cbom and --markdown would both write to ",
        ),
        (&["--cbom", file, "--exclude", "[z-a]"], "`[z-a]`"),
        (&["--cbom", file, "--exclude", "./app/"], "`./app/`"),
        (&["--cbom", file, "--fail-on", "unknown"], "invalid value"),
        (&["--output", file], "unexpected argument"),
    ] {
        let (code, stdout, stderr) = run(&root, options);
        assert_eq!(code, Some(2), "{options:?}: {stderr}");
        assert_eq!(stdout, "", "{options:?}");
        assert!(stderr.contains(message), "{options:?}: {stderr}");
        assert!(!Path::new(file).exists(), "{options:?}");
    }
}

#[test]
fn the_strict_gate_fails_on_java_that_does_not_parse() {
    let root = fresh_tree("cli-malformed");
    fs::write(root.join("Broken.java"), "class Broken { void a( { }\n").unwrap();
    for (options, code, last_line) in [
        (&[][..], 0, "files scanned: 2, skipped: 0, findings: 0"),
        (
            &["--fail-on-skipped"],
            1,
            "failed: 1 Java file with syntax errors (--fail-on-skipped)",
        ),
        (
            &["--fail-on-skipped", "--exclude", "Broken.java"],
            0,
            "files scanned: 1, skipped: 0, findings: 0",
        ),
    ] {
        let (found, _, stderr) = run(&root, options);
        assert_eq!(found, Some(code), "{options:?}: {stderr}");
        assert_eq!(stderr.lines().last(), Some(last_line), "{options:?}");
    }
}

#[test]
fn a_module_import_is_read_and_is_no_syntax_error() {
    let root = fresh_tree("cli-module-import");
    fs::write(
        root.join("Old.java"),
        "import module java.base;\n\
         class Old { Object a() throws Exception { return Cipher.getInstance(\"DES\"); } }\n",
    )
    .unwrap();

    let (code, stdout, stderr) = run(&root, &["--fail-on-skipped"]);

    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stderr, "files scanned: 2, skipped: 0, findings: 1\n");
    assert!(stdout.contains("Old.java:2"), "{stdout}");
}

#[test]
fn a_class_of_the_project_beside_a_file_is_not_taken_for_the_jdk_class() {
    let root = fresh_tree("cli-class-beside");
    let write = |path: &str, text: &str| {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let own = "class Mac { static Object getInstance(String name) { return name; } }\n";
    let caller = "import module java.base;\n\
                  class Port { Object a() { return Mac.getInstance(\"HmacMD5\"); } }\n";
    write("net/Mac.java", own);
    write("net/Port.java", caller);
    write("seal/Port.java", caller);

    // A file that `--exclude` matches still declares its class.
    for options in [&[][..], &["--exclude", "Mac.java"]] {
        let (code, stdout, stderr) = run(&root, &[options, &["--cbom", "-"]].concat());

        assert_eq!(code, Some(0), "{stderr}");
        assert!(stdout.contains("seal/Port.java"), "{options:?}: {stdout}");
        assert!(!stdout.contains("net/Port.java"), "{options:?}: {stdout}");
    }
}

#[test]
fn a_file_that_declares_no_class_of_its_name_hides_nothing_from_the_gate() {
    let root = fresh_tree("cli-class-not-beside");
    fs::write(
        root.join("Port.java"),
        "package org.harborline.net;\n\
         import javax.crypto.*;\n\
         class Port { Object a() throws Exception { return Cipher.getInstance(\"DES\"); } }\n",
    )
    .unwrap();
    let declared = "class Cipher { static Object getInstance(String name) { return name; } }\n";

    for (beside, code) in [
        (String::new(), 1),
        (
            format!("/*\npackage org.harborline.net;\n{declared}*/\n"),
            1,
        ),
        (format!("package org.harborline.seal;\n{declared}"), 1),
        (format!("package org.harborline.net;\n{declared}"), 0),
    ] {
        fs::write(root.join("Cipher.java"), &beside).unwrap();
        let (found, _, stderr) = run(&root, &["--fail-on", "weak-now"]);
        assert_eq!(found, Some(code), "{beside}: {stderr}");
    }
}

#[test]
fn a_reader_that_stops_changes_neither_the_outputs_nor_the_exit_code() {
    let root = gated_tree("cli-closed-pipe");
    let cbom = root.join("out.json");
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let status = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .arg("scan")
        .arg(&root)
        .args(["--fail-on", "weak-now", "--cbom"])
        .arg(&cbom)
        .stdout(writer.try_clone().unwrap())
        .stderr(writer)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
    let _: serde_json::Value = serde_json::from_slice(&fs::read(&cbom).unwrap()).unwrap();
}

#[test]
fn two_names_for_one_file_lose_no_output() {
    let root = gated_tree("cli-two-names");
    let file = root.join("out.json");
    let mut names = vec![root.join("app").join("..").join("out.json")];
    if cfg!(windows) {
        names.push(root.join("OUT.json"));
    }
    for name in &names {
        let _ = fs::remove_file(&file);
        let options = [
            "--cbom",
            file.to_str().unwrap(),
            "--markdown",
            name.to_str().unwrap(),
        ];
        // The names can be told to be one once the CBOM is there.
        let (code, stdout, stderr) = run(&root, &options);
        assert_eq!(code, Some(2), "{stderr}");
        assert_eq!(stdout, "");
        assert!(
            stderr.contains("--cbom and --markdown would both write to "),
            "{stderr}"
        );
        let bom: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(bom["bomFormat"], "CycloneDX");
        // From then on, before the scan.
        fs::write(&file, "from an earlier run").unwrap();
        let (code, _, stderr) = run(&root, &options);
        assert_eq!(code, Some(2), "{stderr}");
        // The scan itself would warn about the POM first.
        assert!(stderr.starts_with("error: "), "{stderr}");
        assert_eq!(fs::read_to_string(&file).unwrap(), "from an earlier run");
    }
}

#[test]
fn a_dash_is_standard_output_even_next_to_a_file_of_that_name() {
    let root = gated_tree("cli-dash");
    fs::write(root.join("-"), "").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_shorline"))
        .args(["scan", "--cbom", "-", "--markdown", "./-"])
        .current_dir(&root)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let _: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let page = fs::read_to_string(root.join("-")).unwrap();
    assert!(page.starts_with("## Shorline\n"), "{page}");
}

#[test]
fn a_scan_of_no_file_passes_and_says_so() {
    let root = gated_tree("cli-nothing");
    let empty = root.join("empty");
    fs::create_dir_all(&empty).unwrap();
    let gate = ["--fail-on", "quantum-vulnerable", "--fail-on-skipped"];
    for (path, options) in [
        (&empty, gate.to_vec()),
        (&root, [&gate[..], &["--exclude", "*"]].concat()),
    ] {
        let (code, stdout, stderr) = run(path, &options);
        assert_eq!(code, Some(0), "{stderr}");
        assert_eq!(stdout, "No Java or build file was scanned.\n");
        assert!(
            stderr.starts_with("warning: no Java or build file was scanned in "),
            "{stderr}"
        );
        assert!(
            stderr.ends_with("\nfiles scanned: 0, skipped: 0, findings: 0\n"),
            "{stderr}"
        );
    }
}

#[test]
fn a_name_from_the_tree_is_no_command_to_a_ci_runner() {
    let root = fresh_tree("cli-runner-command");
    let directory = root.join("##[set-output name=version;]x");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("pom.xml"), "<project>").unwrap();
    fs::write(
        directory.join("Keys.java"),
        "class Keys { Object a() throws Exception { return java.security.KeyFactory.getInstance(\"##vso[task.complete]x\"); } }\n",
    )
    .unwrap();
    for options in [
        &[][..],
        &["--markdown", "-"],
        &["--cbom", "-"],
        &["--sarif", "-"],
    ] {
        let (code, stdout, stderr) = run(&root, options);
        assert_eq!(code, Some(0), "{stderr}");
        for text in [&stdout, &stderr] {
            let text = text.replace("## Shorline\n", "");
            assert!(!text.contains("##"), "{text}");
        }
        assert!(stderr.contains("[set-output name=version;]x"), "{stderr}");
        if options.contains(&"--cbom") {
            let bom: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(
                bom["components"][0]["evidence"]["occurrences"][0]["location"],
                "##[set-output name=version;]x/Keys.java"
            );
        }
    }
}

/// Only Unix lets a file name hold a line break.
#[cfg(unix)]
#[test]
fn a_file_name_starts_no_line_of_the_log() {
    let root = fresh_tree("cli-hostile-name");
    let directory = root.join("a\n::error::b\u{1b}[2J");
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("pom.xml"), "<project>").unwrap();
    fs::write(
        directory.join("Keys.java"),
        "class Keys { Object a() throws Exception { return java.security.KeyFactory.getInstance(\"RSA\"); } void b( { } }\n",
    )
    .unwrap();
    let (code, stdout, stderr) = run(&root, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    for text in [&stdout, &stderr] {
        assert!(text.contains(r"a\n::error::b\u{1b}[2J"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(
            !text.lines().any(|line| line.trim_start().starts_with("::")),
            "{text}"
        );
    }
}

#[test]
fn an_hmac_over_sha1_is_noted_and_fails_no_gate() {
    let root = fresh_tree("cli-sha1-note");
    fs::write(
        root.join("Macs.java"),
        "class Macs { void a() throws Exception { javax.crypto.Mac.getInstance(\"HmacSHA1\"); } }\n",
    )
    .unwrap();
    let baseline = baseline_of(&root, "cli-sha1-note");
    let bom = fs::read_to_string(&baseline).unwrap();
    assert!(bom.contains("\"shorline:nist-note\""), "{bom}");

    let gate = ["--fail-on", "quantum-vulnerable"];
    let (code, stdout, stderr) = run(&root, &gate);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "\
Found no call to a quantum-vulnerable, weak or unknown algorithm.

Also found: 1 algorithm with no known problem.
Of the algorithms with no known problem, 1 uses SHA-1, which NIST retires by the end of 2030.
"
    );
    // A baseline that holds the note is read as any other.
    let (code, _, stderr) = run(
        &root,
        &[&gate[..], &["--baseline", baseline.to_str().unwrap()]].concat(),
    );
    assert_eq!(code, Some(0), "{stderr}");
    let (code, stdout, stderr) = run(&root, &["--sarif", "-"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(sarif_results(&stdout), []);
}

#[test]
fn a_key_built_from_bytes_is_listed_and_fails_no_gate() {
    let root = fresh_tree("cli-key-material");
    let keys = |count: usize| {
        let key = "new javax.crypto.spec.SecretKeySpec(new byte[8], \"DES\");";
        format!(
            "class Keys {{ void a() {{ {} }} }}\n",
            vec![key; count].join("\n")
        )
    };
    fs::write(root.join("Keys.java"), keys(1)).unwrap();
    let baseline = baseline_of(&root, "cli-key-material");

    // The key is for a weak algorithm, and the gate passes: only a call
    // that uses the key would fail it.
    let (code, stdout, stderr) = run(&root, &["--fail-on", "weak-now"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "\
Found no call to a quantum-vulnerable, weak or unknown algorithm.

Also found: 1 key built from bytes.
"
    );
    let (code, stdout, stderr) = run(&root, &["--sarif", "-"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(sarif_results(&stdout), []);

    let bom: serde_json::Value = serde_json::from_slice(&fs::read(&baseline).unwrap()).unwrap();
    let components = bom["components"].as_array().unwrap();
    assert_eq!(components.len(), 1, "{components:?}");
    assert_eq!(components[0]["name"], "DES key, 64 bits");
    assert_eq!(
        components[0]["cryptoProperties"],
        serde_json::json!({
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": { "type": "secret-key", "size": 64 },
        })
    );

    // More keys are not new uses, and fewer leave nothing behind.
    let gate = [
        "--fail-on",
        "weak-now",
        "--baseline",
        baseline.to_str().unwrap(),
    ];
    for count in [3, 0] {
        fs::write(root.join("Keys.java"), keys(count)).unwrap();
        let (code, _, stderr) = run(&root, &gate);
        assert_eq!(code, Some(0), "{count} keys: {stderr}");
        assert!(!stderr.contains("no longer has"), "{count} keys: {stderr}");
    }
}

/// The rule, the path and the line of each result in a SARIF document.
fn sarif_results(document: &str) -> Vec<(String, String, u64)> {
    let log: serde_json::Value = serde_json::from_str(document).unwrap();
    let text = |value: &serde_json::Value, path: &str| {
        value.pointer(path).unwrap().as_str().unwrap().to_owned()
    };
    let results = log.pointer("/runs/0/results").unwrap().as_array().unwrap();
    results
        .iter()
        .map(|result| {
            let place = result.pointer("/locations/0/physicalLocation").unwrap();
            let line = place.pointer("/region/startLine").unwrap();
            (
                text(result, "/ruleId"),
                text(place, "/artifactLocation/uri"),
                line.as_u64().unwrap(),
            )
        })
        .collect()
}

#[test]
fn scan_writes_sarif_with_paths_from_the_root_of_the_repository() {
    let root = gated_tree("cli-sarif");
    // The tree is a repository of its own, whatever holds the target
    // directory.
    fs::create_dir_all(root.join(".git")).unwrap();
    let result = |rule: &str, path: &str| (rule.to_owned(), path.to_owned(), 1);

    let (code, stdout, stderr) = run(&root, &["--sarif", "-"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        sarif_results(&stdout),
        [
            result("quantum-vulnerable/rsa", "app/src/main/java/Keys.java"),
            result("weak-now/md5", "app/src/test/java/SumTest.java"),
        ]
    );
    // The document takes the place of the table.
    assert!(!stdout.contains("FIRST SEEN"), "{stdout}");

    // A scan of a directory inside the repository names the same files.
    let file = root.join("out.sarif");
    let options = ["--sarif", file.to_str().unwrap(), "--fail-on", "weak-now"];
    let (code, stdout, stderr) = run(&root.join("app").join("src"), &options);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.contains("FIRST SEEN"), "{stdout}");
    assert_eq!(
        sarif_results(&fs::read_to_string(&file).unwrap()),
        [
            result("quantum-vulnerable/rsa", "app/src/main/java/Keys.java"),
            result("weak-now/md5", "app/src/test/java/SumTest.java"),
        ]
    );

    // What `--exclude` leaves out is no result.
    let (code, stdout, stderr) = run(&root, &["--sarif", "-", "--exclude", "**/src/test/"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        sarif_results(&stdout),
        [result(
            "quantum-vulnerable/rsa",
            "app/src/main/java/Keys.java"
        )]
    );
}

#[test]
fn every_pair_of_outputs_needs_two_places() {
    let root = gated_tree("cli-output-pairs");
    let file = root.join("out.txt");
    let file = file.to_str().unwrap();
    for (options, message) in [
        (
            &["--cbom", "-", "--sarif", "-"][..],
            "--cbom and --sarif would both write to standard output",
        ),
        (
            &["--sarif", "-", "--markdown", "-"],
            "--sarif and --markdown would both write to standard output",
        ),
        (
            &["--sarif", file, "--cbom", file],
            "--cbom and --sarif would both write to ",
        ),
        (
            &["--markdown", file, "--sarif", file],
            "--sarif and --markdown would both write to ",
        ),
        (
            &["--cbom", "a.json", "--sarif", file, "--markdown", file],
            "--sarif and --markdown would both write to ",
        ),
    ] {
        let (code, stdout, stderr) = run(&root, options);
        assert_eq!(code, Some(2), "{options:?}: {stderr}");
        assert_eq!(stdout, "", "{options:?}");
        assert!(stderr.contains(message), "{options:?}: {stderr}");
        assert!(!Path::new(file).exists(), "{options:?}");
    }

    // Three places are fine, and one of them may be standard output.
    let sarif = root.join("out.sarif");
    let cbom = root.join("out.cdx.json");
    let options = [
        "--sarif",
        sarif.to_str().unwrap(),
        "--cbom",
        cbom.to_str().unwrap(),
        "--markdown",
        "-",
    ];
    let (code, stdout, stderr) = run(&root, &options);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.starts_with("## Shorline\n"), "{stdout}");
    assert_eq!(sarif_results(&fs::read_to_string(&sarif).unwrap()).len(), 2);
    let bom: serde_json::Value = serde_json::from_slice(&fs::read(&cbom).unwrap()).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
}

#[test]
fn names_from_the_tree_are_data_in_the_sarif_file() {
    let root = fresh_tree("cli-sarif-hostile");
    fs::create_dir_all(root.join(".git")).unwrap();
    let directory = root.join("a b").join("##[set-output name=v;]x");
    fs::create_dir_all(&directory).unwrap();
    fs::write(
        directory.join("Keys.java"),
        "class Keys { Object a() { return new java.security.spec.ECGenParameterSpec(\"##[x](1){0}\"); } }\n",
    )
    .unwrap();
    let (code, stdout, stderr) = run(&root, &["--sarif", "-"]);
    assert_eq!(code, Some(0), "{stderr}");
    // No command to a CI runner, in a log that shows the document.
    assert!(!stdout.contains("##"), "{stdout}");
    let log: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let result = &log["runs"][0]["results"][0];
    // A name that could be markup is not in the message.
    assert_eq!(result["message"]["text"], "EC is quantum-vulnerable.");
    assert_eq!(result["properties"]["shorline:algorithm"], "EC-##[x](1){0}");
    assert_eq!(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "a%20b/%23%23%5Bset-output%20name%3Dv%3B%5Dx/Keys.java"
    );
}

#[test]
fn past_the_limit_of_github_the_sarif_file_keeps_the_most_urgent_results() {
    let root = fresh_tree("cli-sarif-limit");
    fs::create_dir_all(root.join(".git")).unwrap();
    let mut source = "class Keys { void a() throws Exception {\n".to_owned();
    for _ in 0..25_001 {
        source.push_str("java.security.KeyFactory.getInstance(\"RSA\");\n");
    }
    source.push_str("java.security.MessageDigest.getInstance(\"MD5\"); } }\n");
    fs::write(root.join("Keys.java"), source).unwrap();
    let file = root.join("out.sarif");

    let (code, _, stderr) = run(&root, &["--sarif", file.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.contains(
            "warning: the SARIF file holds the 25000 most urgent results, the most GitHub \
             takes; 2 more are left out\n"
        ),
        "{stderr}"
    );
    let results = sarif_results(&fs::read_to_string(&file).unwrap());
    assert_eq!(results.len(), 25_000);
    let result = |rule: &str, line| (rule.to_owned(), "Keys.java".to_owned(), line);
    assert_eq!(results.first(), Some(&result("weak-now/md5", 25_003)));
    assert_eq!(results.get(1), Some(&result("quantum-vulnerable/rsa", 2)));
    assert_eq!(
        results.last(),
        Some(&result("quantum-vulnerable/rsa", 25_000))
    );
}

#[test]
fn a_retired_tls_version_fails_the_gate_and_any_other_does_not() {
    let root = fresh_tree("cli-protocol");
    let contexts = |names: &[&str]| {
        let calls: Vec<String> = names
            .iter()
            .map(|name| format!("javax.net.ssl.SSLContext.getInstance(\"{name}\");"))
            .collect();
        format!(
            "class Tls {{ void a() throws Exception {{\n{}\n}} }}\n",
            calls.join("\n")
        )
    };
    fs::write(
        root.join("Tls.java"),
        contexts(&["TLS", "TLSv1.3", "SSL", "Default"]),
    )
    .unwrap();
    let baseline = baseline_of(&root, "cli-protocol");
    let (code, stdout, stderr) = run(&root, &["--fail-on", "quantum-vulnerable"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "\
Found no call to a quantum-vulnerable, weak or unknown algorithm.

Also found: 4 TLS contexts.
"
    );

    fs::write(root.join("Tls.java"), contexts(&["TLS", "tlsv1.1"])).unwrap();
    let (code, stdout, stderr) = run(&root, &["--fail-on", "weak-now"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(
        stdout,
        "\
VERDICT   ALGORITHM  USES  FIRST SEEN
weak-now  TLS 1.1       1  Tls.java:3

Also found: 1 TLS context.
"
    );
    let gate = [
        "--fail-on",
        "weak-now",
        "--baseline",
        baseline.to_str().unwrap(),
    ];
    let (code, _, stderr) = run(&root, &gate);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("Tls.java: TLS 1.1 through SSLContext.getInstance"),
        "{stderr}"
    );
    let (_, stdout, _) = run(&root, &["--sarif", "-"]);
    let results = sarif_results(&stdout);
    assert_eq!(results.len(), 1, "{results:?}");
}

/// The names of the calls in a CBOM, each once, in the order they are
/// listed. Constants listed on their own are left out.
fn called_names(cbom: &str) -> Vec<String> {
    let bom: serde_json::Value = serde_json::from_str(cbom).unwrap();
    let list = |value: &serde_json::Value, pointer: &str| -> Vec<serde_json::Value> {
        let list = value.pointer(pointer).and_then(|list| list.as_array());
        list.cloned().unwrap_or_default()
    };
    let text = |value: &serde_json::Value, pointer: &str| {
        let text = value.pointer(pointer).and_then(|text| text.as_str());
        text.unwrap_or_default().to_owned()
    };
    list(&bom, "/components")
        .iter()
        .filter(|component| {
            list(component, "/evidence/occurrences")
                .iter()
                .any(|occurrence| text(occurrence, "/symbol").contains("getInstance"))
        })
        .map(|component| text(component, "/name"))
        .collect()
}

/// Writes a tree with a class `Dock` that hashes with `name`, after the
/// line `imports`, and `others`: paths and sources.
fn dock_tree(
    test: &str,
    imports: &str,
    header: &str,
    name: &str,
    others: &[(&str, &str)],
) -> PathBuf {
    let root = fresh_tree(test);
    let dock = format!(
        "package org.harborline.docks;\nimport java.security.MessageDigest;\n{imports}\n\
         class Dock {header} {{ Object seal() throws Exception {{\n\
         return MessageDigest.getInstance({name}); }} }}\n"
    );
    for (path, source) in others.iter().chain([&("src/Dock.java", dock.as_str())]) {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    root
}

#[test]
fn a_constant_of_another_file_names_the_call() {
    let marks = "package org.harborline.marks;\n\
                 public class Marks { public static final String SEAL = \"SHA-1\"; }\n";
    let root = dock_tree(
        "cli-constant",
        "import org.harborline.marks.Marks;",
        "",
        "Marks.SEAL",
        &[("lib/Marks.java", marks)],
    );

    let (code, stdout, stderr) = run(&root, &["--cbom", "-", "--fail-on", "weak-now"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(called_names(&stdout), ["SHA-1"]);
    // The constant stays listed where it is declared.
    assert!(stdout.contains("\"Marks.SEAL\""), "{stdout}");
    assert!(
        stderr.contains("files scanned: 3, skipped: 0, findings: 2"),
        "{stderr}"
    );

    // A file left out still declares its constant, and is not counted.
    let (_, stdout, stderr) = run(&root, &["--cbom", "-", "--exclude", "lib/"]);
    assert_eq!(called_names(&stdout), ["SHA-1"]);
    assert!(!stdout.contains("\"Marks.SEAL\""), "{stdout}");
    assert!(
        stderr.contains("files scanned: 2, skipped: 0, findings: 1"),
        "{stderr}"
    );
}

#[test]
fn constants_are_followed_through_files_left_out() {
    // `Dock` inherits it through a class whose file does not name it. Java
    // takes it before the one that is imported.
    let inherited = [
        (
            "out/Pier.java",
            "package org.harborline.docks;\nclass Pier extends Quay { }\n",
        ),
        (
            "out/Quay.java",
            "package org.harborline.docks;\nclass Quay { static final String SEAL = \"SHA-384\"; }\n",
        ),
        (
            "out/Marks.java",
            "package org.harborline.marks;\n\
             public class Marks { public static final String SEAL = \"SHA-1\"; }\n",
        ),
    ];
    let import = "import static org.harborline.marks.Marks.SEAL;";
    let root = dock_tree("cli-inherited", import, "extends Pier", "SEAL", &inherited);
    let (_, stdout, _) = run(&root, &["--cbom", "-", "--exclude", "out/"]);
    assert_eq!(called_names(&stdout), ["unknown"]);
    let root = dock_tree("cli-inherited", "", "extends Pier", "SEAL", &inherited);
    let (_, stdout, _) = run(&root, &["--cbom", "-", "--exclude", "out/"]);
    assert_eq!(called_names(&stdout), ["SHA-384"]);

    // Each constant is declared with the next, and the last in a file that
    // has another name.
    let chained = [
        (
            "out/Tides.java",
            "package org.harborline.docks;\nclass Tides { static final String SEAL = Buoys.DEEP; }\n",
        ),
        (
            "out/Anchors.java",
            "package org.harborline.docks;\nclass Buoys { static final String DEEP = \"SHA-512\"; }\n",
        ),
    ];
    let root = dock_tree("cli-chained", "", "", "Tides.SEAL", &chained);
    let (_, stdout, _) = run(&root, &["--cbom", "-", "--exclude", "out/"]);
    assert_eq!(called_names(&stdout), ["SHA-512"]);
}

#[test]
fn files_left_out_are_gone_through_eight_times() {
    // Each class extends the next, whose name is known only once its own file
    // is read. The last is read the first time, since it has the constant.
    for (count, expected) in [(9, "SHA-384"), (10, "unknown")] {
        let files: Vec<(String, String)> = (1..=count)
            .map(|number| {
                let body = if number == count {
                    "{ static final String SEAL = \"SHA-384\"; }".to_owned()
                } else {
                    format!("extends Quay{} {{ }}", number + 1)
                };
                (
                    format!("out/Quay{number}.java"),
                    format!("package org.harborline.docks;\nclass Quay{number} {body}\n"),
                )
            })
            .collect();
        let files: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, source)| (path.as_str(), source.as_str()))
            .collect();
        let root = dock_tree("cli-rounds", "", "extends Quay1", "SEAL", &files);
        let (_, stdout, _) = run(&root, &["--cbom", "-", "--exclude", "out/"]);
        assert_eq!(called_names(&stdout), [expected], "{count} files");
    }
}

#[test]
fn a_copy_of_a_class_that_is_left_out_changes_no_name() {
    let marks = |seal: &str| {
        format!(
            "package org.harborline.marks;\n\
             public class Marks {{ public static final String SEAL = \"{seal}\"; }}\n"
        )
    };
    let root = dock_tree(
        "cli-copy",
        "import org.harborline.marks.Marks;",
        "",
        "Marks.SEAL",
        &[
            ("lib/Marks.java", &marks("MD5")),
            ("old/Marks.java", &marks("SHA-256")),
        ],
    );
    let gate = ["--cbom", "-", "--fail-on", "weak-now"];

    let (code, stdout, stderr) = run(&root, &gate);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(called_names(&stdout), ["unknown"]);

    let (code, stdout, stderr) = run(&root, &[&gate[..], &["--exclude", "old/"]].concat());
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(called_names(&stdout), ["MD5"]);
}
