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
        .arg("scan")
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
        .arg("scan")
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
        .arg("scan")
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
        .arg("scan")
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
        .arg("scan")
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
