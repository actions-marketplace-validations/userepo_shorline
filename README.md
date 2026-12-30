# Shorline

Fast scanner that finds quantum-vulnerable cryptography in Java code, lists the crypto libraries that Maven and Gradle builds declare, and writes a CycloneDX CBOM. It reads source files as they are, so there is nothing to build first.

**Status:** 0.3 covers Java source and Maven and Gradle build files; [What it finds](#what-it-finds) and [Limits](#limits) have the details. Options and output can change in any 0.x release, so pin the version you use in CI.

**Accuracy:** in three projects held back for testing, all 36 alerts outside test code were correct; 31 if weak keys whose size Shorline cannot read are counted as wrong. That is at 0.1.0-rc.5, after fixes that were tried on the same projects, and the checking was automated. At 0.3.0-rc.1, in three projects no version had seen, all 35 were correct. The [accuracy page](https://github.com/userepo/shorline/blob/main/accuracy/README.md) has the method, the results and what Shorline misses.

## Install

Download the archive for your system from the [releases](https://github.com/userepo/shorline/releases), check it against the release's `SHA256SUMS`, and unpack it:

| System | Archive |
| --- | --- |
| Linux, x86-64 | `shorline-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM64 | `shorline-<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple silicon | `shorline-<version>-aarch64-apple-darwin.tar.gz` |
| Windows, x86-64 | `shorline-<version>-x86_64-pc-windows-msvc.zip` |

The Linux programs are static, so they run on any distribution.

From 0.1.0 on, each archive has a build attestation, a signed record of the workflow and the tag it was built from. This command of the GitHub CLI passes only if the release workflow built the archive from that version's tag:

```sh
gh attestation verify <archive> --repo userepo/shorline --signer-workflow userepo/shorline/.github/workflows/release.yml --source-ref refs/tags/v<version>
```

The programs themselves are not signed. macOS may refuse to start one downloaded with a browser: allow it under System Settings > Privacy & Security, or run `xattr -d com.apple.quarantine shorline` in its directory. Windows may warn before its first start.

Each archive also holds the licenses of the components the program is built from: `third-party.html` for the crates, `third-party-rust-std.html` for Rust's standard library and, on Linux, `third-party-musl.txt` for the musl C library.

### With cargo

Building Shorline needs Rust 1.100 or later and a C compiler, which builds the Java grammar. From crates.io:

```sh
cargo install --locked shorline
```

`--locked` builds with the versions of other crates that the release was tested with. Without it, cargo picks newer ones.

From a checkout of this repository:

```sh
cargo build --release
```

The binary is `target/release/shorline` (`shorline.exe` on Windows).

## Usage

Scan the current directory and print what needs attention:

```sh
shorline scan
```

```text
VERDICT             ALGORITHM  USES  FIRST SEEN
weak-now            MD5           1  src/main/java/app/Sums.java:12
quantum-vulnerable  RSA-2048      3  src/main/java/app/Keys.java:31

Also found: 4 algorithms with no known problem, 2 crypto libraries.
```

Scan another directory and write the CBOM to a file:

```sh
shorline scan path/to/project --cbom cbom.cdx.json
```

| Option | Effect |
| --- | --- |
| `--cbom <file>` | Writes the CBOM. |
| `--sarif <file>` | Writes the calls that need attention as SARIF 2.1.0, for GitHub code scanning. |
| `--markdown <file>` | Writes the table as Markdown, up to 100 rows. |
| `--exclude <pattern>` | Leaves out what is found in matching paths. May be repeated. |
| `--fail-on weak-now` | Fails the scan if a call uses an algorithm that is weak now, or a retired version of TLS. |
| `--fail-on quantum-vulnerable` | Fails the scan if a call uses one that is quantum-vulnerable or weak now. |
| `--fail-on-skipped` | Fails the scan if a file or directory was skipped, or a Java file has syntax errors. |
| `--baseline <file>` | With `--fail-on`, fails only on uses that this earlier CBOM does not list, or lists with a milder verdict. Without `--fail-on` it is an error. See below. |

`--cbom`, `--sarif` and `--markdown` each replace their file, and each needs a file of its own. One of them may be `-`, which writes to standard output in place of the table. Use that to add the table to a GitHub job summary:

```sh
shorline scan --markdown - >> "$GITHUB_STEP_SUMMARY"
```

The exit code is 0 when the scan passes, 1 when one of the `--fail-on` options fails it, and 2 on an error. A scan that fails still writes its outputs. A scan that finds no Java or build file passes, with a warning.

Only calls count for `--fail-on`: a library, a constant that names an algorithm, or a key built from bytes fails nothing. Neither does a call whose algorithm Shorline does not know or cannot read. The table lists such calls as `unknown`, and with them those whose algorithm it can read but does not rate, such as a SHA-512 cut short. So a scan that passes may still have some to check by hand. A TLS context counts as a call when it asks for a retired version, and fails nothing otherwise. One whose name Shorline cannot read may ask for a retired version too; it has no row, and such contexts are counted apart under the table.

The scan trusts the `.gitignore` files in the tree. A file that one of them matches is not scanned, even if git tracks it, and neither are hidden files and symbolic links. So a pull request that changes a `.gitignore` can hide code from `--fail-on`.

Patterns for `--exclude` are written as in a `.gitignore` file at the top of the scanned directory, with forward slashes on every system. `**/src/test/` leaves out the test code of every module; `src/test/` only that at the top. Excluded files are not counted. An excluded build file is still read, since it may set a version that another one uses; an excluded Java file is read only when a scanned file may need what it declares: a constant that names an algorithm, or a class named like one Shorline looks for, such as `Mac`. Nothing in an excluded file is reported.

A count goes to standard error:

```text
files scanned: 42, skipped: 0, findings: 7
```

`skipped` counts files and directories Shorline could not read, including a build file over 4 MiB, a `pom.xml` that cannot be read as a POM, a version catalog that is not TOML, and a Java file that takes more than 10 seconds to parse. The 10 seconds are elapsed time, so a file close to the limit can be skipped on a slower or busier machine. A Java file with syntax errors is not skipped: what parses is scanned, with a warning that findings may be missing.

Files are scanned in parallel, one thread per logical CPU. To use fewer, set `RAYON_NUM_THREADS`, such as `RAYON_NUM_THREADS=4`. The output is the same on any number of threads.

### Failing only on new uses

A project that already uses RSA fails `--fail-on quantum-vulnerable` on every run until all of it is replaced. A baseline lets the gate pass what is there today and fail on what is added. Write today's CBOM once and commit it:

```sh
shorline scan --cbom shorline-baseline.cdx.json
```

Write it with the same `--exclude` options as the gate run. Then give it to each scan of the same directory:

```sh
shorline scan --fail-on quantum-vulnerable --baseline shorline-baseline.cdx.json
```

- **New:** a file has more calls of an algorithm through one API, such as RSA through `KeyPairGenerator.getInstance`, than the baseline lists for it. A retired version of TLS counts as an algorithm does. Lines do not count, so code that moves within its file is not new. Calls are counted as the CBOM lists them, so two calls on one line are one when their source text there reads the same, where the table counts two. That text leaves out what can hold a secret, so `load("a")` and `load("b")` read the same.
- **Verdicts:** a use counts as listed only when the baseline gave it the verdict it has now, or a worse one. One listed with a milder verdict is new, though the code is the same. So the gate reports a use that an update of Shorline rates worse, as `1 use where the baseline has 1 with a milder verdict`. A use listed with no verdict this version knows, as a baseline from a later Shorline may hold, is new too.
- **Reported:** each place with new uses, a file, an algorithm and an API, goes to standard error and to the `--markdown` summary with its lines. Both name the first 100 places, and the summary stops sooner if they are long. When nothing is new, both say so. The table and the other outputs still list every use.
- **Keys:** a key built from bytes is not a use. The baseline does not count it, so a key is never new.
- **Limits:** a renamed or moved file counts as new. A Shorline update that finds calls it did not read before, names an algorithm more exactly or rates one worse makes old uses new, so Shorline warns when another version wrote the baseline. In either case, look at what is new, then write the baseline again.
- **Removed uses:** a use removed from the code stays in the baseline, and a new use at its place passes until the baseline is written again. Standard error and the summary say how many such uses the baseline lists at the gate's verdict or worse, leaving out files that `--exclude` matches. A removed name constant counts too when calls use its algorithm, as the CBOM lists them together.
- **Updating:** `--baseline` and `--cbom` may name the same file. The run is gated by the old baseline, then writes the new one over it, even when the gate fails. That accepts every use it found, so do it on purpose, not in every run.
- **The file:** a CBOM that Shorline wrote, of at most 64 MiB. Anything else is an error. `--sarif` and `--markdown` may not name it.
- **Pull requests:** a pull request can change the baseline it is gated by, as it can a `.gitignore`. Have CODEOWNERS review changes to the baseline, or read it from the base branch before the scan, such as with `git restore --source=origin/main -- shorline-baseline.cdx.json` once `main` is fetched. That writes the file as Git holds it, in any shell; a shell redirect such as `git show … >` may change its encoding.

## GitHub Action

The Action scans the checked-out code, adds the table to the job summary, and can fail the job:

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@v7
  - uses: userepo/shorline@v0.3.0
    with:
      fail-on: weak-now
```

| Input | Default | Effect |
| --- | --- | --- |
| `path` | `.` | The directory to scan. |
| `fail-on` | empty | `weak-now` or `quantum-vulnerable`, as for `--fail-on`. Empty fails on nothing. |
| `fail-on-skipped` | `false` | `true` fails the job as `--fail-on-skipped` does. |
| `exclude` | empty | Patterns as for `--exclude`, one per line. |
| `baseline` | empty | A CBOM, as for `--baseline`, from a scan of the same `path`. Not read while `fail-on` is empty. |
| `code-scanning` | `false` | `true` uploads the SARIF file to GitHub code scanning; see below. |
| `category` | `shorline` | The code scanning category. Give each scan its own when a repository uploads several. |
| `binary` | empty | A Shorline program to run in place of the release one. |
| `token` | the job's token | The token that downloads the release. |

| Output | Value |
| --- | --- |
| `cbom` | The path of the CBOM. |
| `sarif` | The path of the SARIF file. |
| `exit-code` | Shorline's exit code: 0 when the scan passed, 1 when the gate failed it, 2 or more when the scan stopped with an error, which fails the step. |

To keep the CBOM, upload it as an artifact:

```yaml
  - uses: userepo/shorline@v0.3.0
    id: shorline
  - uses: actions/upload-artifact@v7
    with:
      name: cbom
      path: ${{ steps.shorline.outputs.cbom }}
```

- The Action downloads the release of its own version from github.com and checks it against the release's SHA-256 sums before it runs it. The sums come from the same release, so they show a damaged download, not a replaced release.
- It runs on Linux (x86-64 and ARM64), macOS (Apple silicon) and Windows (x86-64), and needs `bash` and `gh`, which GitHub's runners have. On GitHub Enterprise Server, give it a github.com token as `token`, or download the program yourself and give its path as `binary`.
- A tag can be moved to other code. Pinning the Action by its full commit hash, as in `userepo/shorline@<commit>`, fixes the Action's own steps and the version it downloads. The program still comes from that version's release.
- When the gate fails, the Action uploads the SARIF file first, then fails the job.
- The files are written to the runner's temporary directory, not to the checked-out code.

## Code scanning on GitHub

`--sarif` writes one result for each call that is `quantum-vulnerable` or `weak-now`. Uploaded to GitHub, the results show as code scanning alerts and as annotations on pull requests. The Action uploads them with `code-scanning: true`:

```yaml
permissions:
  security-events: write
  contents: read
steps:
  - uses: actions/checkout@v7
  - uses: userepo/shorline@v0.3.0
    with:
      code-scanning: true
```

Without the Action, upload the file with GitHub's `upload-sarif` action:

```yaml
  - run: shorline scan --sarif shorline.sarif
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: shorline.sarif
```

Code scanning is free on public repositories. A private one needs GitHub Code Security, and its workflow also needs `actions: read`.

Calls with an `unknown` algorithm, constants and libraries are not in the file; the table and the CBOM list them.

A rule names the problem, so that filtering alerts by rule answers a question such as "where is SHA-1 used?":

| Rules | Severity on GitHub | Fails a pull request check by default |
| --- | --- | --- |
| `weak-now/` plus `md2`, `md4`, `md5`, `sha-1`, `des`, `3des`, `rc2`, `rc4`, `64-bit-block`, `short-key` or `retired-tls` | High (7.5) | Yes |
| `quantum-vulnerable/` plus `rsa`, `rsa-x931`, `rsa-pkcs1`, `dsa`, `dh`, `mqv`, `elgamal`, `dhies`, `ec`, `ecdsa`, `ecdh`, `xdh`, `ecmqv`, `ecnr`, `ecies`, `eddsa` or `sm2` | Medium (5.0) | No |

- A `weak-now` result takes the rule of what makes it weak: `SHA1withRSA` is under `weak-now/sha-1`, RSA with a 1024-bit key under `weak-now/short-key`, and integrated encryption with 3DES under `weak-now/3des`. A weak cipher keyed from a password takes the cipher's rule: `PBEWithMD5AndDES` is under `weak-now/des`. Blowfish, CAST5, IDEA, Skipjack, TEA, XTEA and RC5 share `weak-now/64-bit-block`, and the alert names the cipher. So `quantum-vulnerable/rsa` lists the RSA calls with no such problem, apart from the two kinds in the next point; the CBOM lists every RSA call.
- Two ways of using RSA have rules of their own, since NIST no longer approves them: signatures in the X9.31 format, such as `SHA256withRSA/X9.31`, are under `quantum-vulnerable/rsa-x931`, and encryption with PKCS #1 v1.5 padding, such as `RSA/ECB/PKCS1Padding`, is under `quantum-vulnerable/rsa-pkcs1`.
- X25519 and X448 are under `quantum-vulnerable/xdh`, and not under `quantum-vulnerable/ecdh`, since NIST does not approve them. Nothing breaks them today. Where Shorline cannot tell which of the two the code uses, as for `KeyAgreement.getInstance("XDH")`, the alert says `XDH`. A curve spec that names one, such as `new ECGenParameterSpec("X25519")`, is reported as that one, and so is an XDH generator given the size that picks one, such as `initialize(255)`.
- To fail pull requests on quantum-vulnerable calls too, set the threshold of the code scanning rule in a GitHub ruleset to "Medium or higher".
- Each result carries the rule that detected the call as the property `shorline:rule`, and the algorithm's name in the CBOM as `shorline:algorithm`.
- An alert for a default ends with "It is a default: code elsewhere can pick another algorithm."
- An alert's message names the algorithm as the CBOM does, such as `RSA-2048`. A name with anything but letters, digits, `-`, `_`, `/`, `.` and `+` can only come from text in the scanned code, such as a curve's name. The message then names the family, such as `EC`, so that nothing from the code can show as a link in an alert.
- Paths start at the root of the git repository, since GitHub reads them from there. That is the scanned directory, if it has a `.git` in it, or else the nearest directory above it that does. A submodule has a `.git` of its own, so the paths of a scan inside one start at the submodule: upload such a scan from the submodule's own repository. Outside a repository they start at the scanned directory.
- GitHub takes at most 25,000 results in a file. Past that, Shorline keeps the `weak-now` results first and warns how many it left out.

## Reading the CBOM

Each algorithm is a component of type `cryptographic-asset`. Its `evidence` lists the file, line, symbol and source text of every place it was seen. The symbol is the API a call went through, or the constant's name. Its `primitive` is CycloneDX's word for what the algorithm does, such as `signature`, `hash` or `kdf`: a key-derivation function, password hashing included. The mask generation function MGF1 is `other`. Its `properties` carry what Shorline concluded:

| Property | Meaning |
| --- | --- |
| `shorline:verdict` | `fine`, `quantum-vulnerable`, `weak-now` or `unknown` |
| `shorline:nist-transition` | on quantum-vulnerable assets, what NIST says about the end of the algorithm's use: its transition dates; for DSA and for RSA signatures in the X9.31 format, that NIST no longer approves them for new signatures; for RSA encryption with PKCS #1 v1.5 padding, that NIST no longer approves it for key transport; for X25519, X448, ElGamal, DHIES, ECIES, ECNR and SM2, that NIST does not approve them |
| `shorline:nist-note` | on `fine` algorithms that use SHA-1, such as an HMAC: when NIST retires SHA-1. Not on keys |
| `shorline:confidence` | `high` when a call, or the code that builds a key, names the algorithm, `default` when it names it as a default that other code can change, `medium` when it names none, `low` when only a constant or a library declaration was seen; the highest across every place |
| `shorline:rule` | the rule that matched, once per rule |
| `shorline:scope` | on libraries: each Maven scope or Gradle configuration the library is declared in, such as `compile`, `implementation` or `runtimeClasspath`; in a Gradle script, other calls given coordinates count too, such as `force` |

Keys built from bytes are components of type `cryptographic-asset` too, with the asset type `related-crypto-material` in place of `algorithm`: one for each algorithm the keys are for, at each size. Such a component is named `AES key`, or `AES key, 128 bits` where the code shows the size. Its `relatedCryptoMaterialProperties` give the type `secret-key` and, when known, the `size` in bits. It has the same properties, except `shorline:nist-note`, with the verdict of the algorithm the key is for, and does not refer to that algorithm's component. In the source text, the bytes of a key stay only when they are a plain name, as in `new SecretKeySpec(keyBytes, "AES")`.

Protocols are components of type `cryptographic-asset` with the asset type `protocol`: one for each version, such as `TLS 1.2`, or `TLS` where the name gives none. A call whose name Shorline cannot read is listed under `unknown protocol`. Their `protocolProperties` give the `version` when known, and the type: `tls` for TLS and for `SSL` with no version, `other` for SSL 2.0, SSL 3.0, DTLS and any name Shorline does not know, and `unknown` for a name it cannot read. They have the same properties, with the verdict `weak-now` for a retired version and `unknown` for any other.

Each crypto library a build file declares, at each version, is a component of type `library`. Its `bom-ref` and `purl` are its package URL, such as `pkg:maven/org.bouncycastle/bcprov-jdk18on@1.86`, and its `description` says what the library is for. Its `evidence` lists every declaration, with the coordinates as the file writes them. A library has no verdict: the build file names it, not which of its algorithms the code uses. A library in a version catalog has no scope, since a catalog names no configuration.

A CBOM is made to be passed on, so the source text leaves out the parts of the code that can hold a secret:

- A string or character literal stays only where the call takes it itself, as in `Cipher.getInstance("AES", "BC")`. One inside another call becomes `…`, as in `new MLKEMExtractor(load(…))`.
- The elements of an array written out become `…`, and so does code that does not parse.
- Comments are left out.

This is not a promise that a CBOM holds no secret. One given straight to a call Shorline reports, or written as a plain number, still shows.

`weak-now` means broken or too weak today, quantum computers aside:

- The hashes MD2, MD4, MD5 and SHA-1.
- The ciphers DES, 3DES, RC2 and RC4, key wraps built on them included, and integrated encryption that encrypts with one, such as `ECIESwithSHA256andDESEDE-CBC`.
- The ciphers Blowfish, CAST5, IDEA, Skipjack, TEA, XTEA and RC5, whose blocks have 64 bits: after about 32 GB under one key, blocks start to repeat and leak plaintext. NIST approves none of them for encryption. RC5-64, whose blocks have 128 bits, is `unknown`.
- RSA, DSA, DH, MQV, DHIES and ElGamal keys under 2048 bits, where Shorline can read the size. Longer keys, and those of unknown size, are `quantum-vulnerable`.
- Signatures and password-based keys built on one of those hashes.
- PBKDF1, the key derivation of PKCS #12 and OpenSSL's own (`EVP_BytesToKey`) over one of those hashes.
- Any other key-derivation function, HMAC and MGF1 over MD2 or MD4.
- SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1 and DTLS 1.0, which RFC 6176, RFC 7568 and RFC 8996 retire.

HMAC over MD5 or SHA-1 is not weak, since collisions do not break it. The same goes for:

- PBKDF2, which uses HMAC, by name or as BouncyCastle's `PKCS5S2ParametersGenerator`.
- A key-derivation function that turns a shared secret into a key: HKDF, KDF1, KDF2, the concatenation KDF and BouncyCastle's `DHKEKGenerator` and `ECDHKEKGenerator`, or the one inside `ECDHwithSHA1KDF`, SM2 encryption or `ECIES`, which BouncyCastle runs with SHA-1 unless the name gives another hash.
- The mask generator `MGF1BytesGenerator`, and `HMacDSAKCalculator`, which runs an HMAC.

NIST retires SHA-1 for these uses too, by the end of 2030. An algorithm that uses SHA-1 and is `fine` carries that as a note, not an alert: in the CBOM as `shorline:nist-note`, and in a line under the table that counts the ones calls use. One seen only in a name constant has the note in the CBOM alone. One over MD5 gets no note, since NIST never approved MD5.

Argon2, scrypt and bcrypt are `fine`. PBKDF1, the derivation of PKCS #12 and OpenSSL's are `unknown` where Shorline cannot read their hash. So is a SHA-512 cut to fewer than 224 bits, as in `new SHA512tDigest(128)`, when it is used as a plain hash: it gives less than 112 bits of security.

## What it finds

- `shorline scan` walks a directory, skipping hidden files and what `.gitignore` excludes. It prints a table, writes a CycloneDX 1.6 CBOM in JSON and a SARIF file for GitHub code scanning, and can fail a build.
- In Java source, it finds the calls that pick an algorithm by name: `Cipher`, `Signature`, `KeyPairGenerator`, `KeyAgreement`, `KeyFactory`, `SecretKeyFactory`, `MessageDigest`, `Mac`, `KeyGenerator`, `KEM`, `KDF`, `AlgorithmParameters` and `AlgorithmParameterGenerator`, curves chosen with `new ECGenParameterSpec(...)`, and curves and parameter sets chosen with `new NamedParameterSpec(...)`.
- It finds BouncyCastle's own classes: engines, key wraps, integrated encryption, modes, paddings, signers, key agreement, KEMs, key pair generators, key derivation and password hashing, the MACs `HMac`, `CMac`, `GMac` and `Poly1305`, digests, those of `DigestFactory` included, and named curves, and the `JcaContentSignerBuilder` that builds the signer of a certificate, a CRL or a CMS message. An engine, signer, digest or MAC built inline as an argument of the class that uses it counts as one use: `new GCMBlockCipher(new AESEngine())` is AES in GCM, and `new PKCS5S2ParametersGenerator(new SHA256Digest())` is `PBKDF2-HMAC-SHA256`.
- A class counts when the file writes its full name or imports it: by name, with its package, as in `import javax.crypto.*;`, or with its module, as in `import module java.base;` or `import module java.se;`. A Java 25 file with no class around its methods has `java.base` without an import. Where a `Mac.java` in the same directory and package declares a `Mac`, that is the class meant, unless the file imports the JDK's by name.
- It reads a name written as a literal, or held in a constant, a local variable, a parameter or a field of the same file.
- It reads a constant that another file of the scanned tree declares: a `static final String`, or a field of an interface, whose value is a literal or another such constant. A call can name it with its class, as in `Algorithms.SEAL`, through a static import, or by its name alone in a class that inherits it. When a name could mean two declarations with different values, Shorline picks neither, and the algorithm is `unknown`. The constant is still listed on its own, where it is declared.
- When the code can pass one of several names, each name it can pass gives a finding of its own at that call, with its own verdict: a local set in several branches, the two sides of `?:`, or a method of the same file that returns one of several names. `MessageDigest.getInstance(old ? "MD5" : "SHA-256")` is a `weak-now` alert for MD5 and a `fine` entry for SHA-256. A method counts when it is `static`, `private` or `final` and has a body, no other method of the file has its name with the same number of parameters or a variable number, and the call is on its class's name or sits in that class outside any class nested there. A parameter that it returns gives the name that the call passes. In a class that extends another, only a call with no arguments counts, since the class may inherit a method that fits the arguments better.
- It reads the names that calls in the same file pass to a method or a constructor, and those that the constants of an enum pass to its constructor. With `void hash(String name) { MessageDigest.getInstance(name); }`, the call `hash("MD5")` gives MD5 at the `getInstance` call. When the method or constructor is `private`, or an enum's constructor, and Shorline can read every use of it, these are plain findings. Otherwise code elsewhere can pass another name, and each is a default, as below. A call of a method counts when it is on the name of the method's class, or by the method's name alone or on `this` in that class outside any class nested there. For a constructor, `new Type(...)`, `this(...)` and `super(...)` count. The file may have no other method or constructor of the name with the same number of parameters or a variable number. For a method, two more things hold: no type in the tree that its class extends or implements may have a method that could take the call, and in a class that extends another, the parameter has to be a `String`.
- It reads a name through an enum that the same file declares: `x.field`, `x.method()` and `x.name()`, where `x` holds a constant of the enum. With `enum Suite { OLD("MD5"), NEW("SHA-256"); final String digest; Suite(String digest) { this.digest = digest; } }`, the call `MessageDigest.getInstance(suite.digest)` gives MD5 and SHA-256 for a parameter `suite`. A field that other code can set gives every constant too, and so does what a method returns, even a method of the same file. Where the file writes out the constants that `x` can hold, as in `Suite.NEW.digest` or after `Suite suite = Suite.NEW;`, it gives only theirs. A method counts when the enum declares it with no parameters, and `x.name()` gives the names of the constants themselves. These are plain findings when the field is `final`, or `private` and set only by the enum's own code. A field that other code can set gives defaults, and so does a constant whose argument Shorline cannot read, for the names of the other constants.
- It reads names from a table that the same file writes out: an array, `List.of`, `Set.of`, `Arrays.asList`, `Map.of`, or `Map.ofEntries` with `Map.entry`. In `for (String name : NAMES)`, `name` gives every element. So do `NAMES[i]` and `NAMES.get(i)`, and `MAP.get(key)` gives every value, when the index or the key can differ from run to run: a parameter, what a method returns, the counter of a loop, or `this`. `MAP.getOrDefault(key, other)` gives `other` too. The table can be held in a constant, a `final` field, a local set once, or a parameter that a call in the file passes it to. The names are plain findings when nothing can change the table: one made with `List.of`, `Set.of`, `Map.of` or `Map.ofEntries`, or an array or an `Arrays.asList` that is `private` or local and that the file only indexes, loops over or asks for its length or the like. They are defaults when other code may change it: when the file writes to it, returns it, passes it to any method, even `Arrays.toString`, or holds it in a second variable. They are also defaults when the table has an element that Shorline cannot read.
- When the code can also pass a name Shorline cannot read, each name it can read is a default: a finding of its own, with its own verdict, that alerts and counts for `--fail-on` like any other. A parameter or a local given a fallback, as in `if (algorithm == null) algorithm = DEFAULT;`, gives its fallback as a default. So does a field: what it is declared with and every name the file assigns it are defaults when a setter, a caller or another file can give it something else. What it is declared with is left out when every constructor, or an initializer block, always replaces it, or a `static` block for a `static` field. A field that only this file assigns, with names alone, gives those names as plain findings. A generator whose name is a default takes no key size.
- It reads the key size or curve a generator is given, such as `initialize(2048)`. A curve held in a name is read as an algorithm name is, when the code can give it only one value. When `new NamedParameterSpec(...)` can be given several names, or a default, each is a finding of its own beside the generator: `new NamedParameterSpec(old ? "X448" : "X25519")` on an XDH generator gives `XDH`, `X448` and `X25519`. A size is read from a number, or from a constant, local, parameter or field of the same file that can hold only that number. A generator held in a field is reported without its size or curve, even where the same method sets it up. A curve or parameter-set spec counts when it is passed in place or through a local variable. One held in a field or returned by a method is a finding of its own, beside the generator.
- It reports string constants that name an algorithm, even when no call it sees uses them. A transformation counts only in full, with a mode or a padding Shorline knows, as in `AES/GCM/NoPadding`.
- It lists each key built from bytes with `new SecretKeySpec(bytes, "AES")`: the algorithm the key is for and, where the file shows how many bytes the key takes, its size. The size is read from an array made as `new byte[16]` or with its elements written out, passed in place or held in a name that can hold only that array, or from the length the constructor is given. A key of more than 1,024 bytes gets no size: that is a buffer, not a key. A key whose name can be one of several is listed under each. A key is inventory: it is in the CBOM and counted under the table, and it never alerts or fails a build. The call that uses the key does.
- It lists each `SSLContext.getInstance(name)` as a protocol, such as TLS 1.2. A retired version alerts as `weak-now`: SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1 and DTLS 1.0. The alert is for the version the code asks for: on current JDKs the name limits only a client, so a server made with `TLSv1.1` still runs TLS 1.3 and TLS 1.2, and the call does not show which side it is for. Any other is in the CBOM and counted under the table, and never alerts, since the name does not say which key exchange a connection runs. `SSL` with no version is one of these: the JDK takes it for `TLS`.
- Each algorithm, and each version of a protocol, becomes one CBOM component, with a verdict and every place it was seen.
- In Maven `pom.xml` files, it finds dependencies on about 20 crypto libraries, such as BouncyCastle, Tink, Conscrypt, Nimbus JOSE+JWT and Apache MINA SSHD. A version written as a property, or left to `dependencyManagement`, is read from the POM and from its parent POMs in the scanned tree. Dependencies on the build's own modules are left out.
- In Gradle builds, it finds the same libraries in three places:
  - Build scripts in Groovy (`*.gradle`) or Kotlin (`*.gradle.kts`): coordinates written as a string, such as `"org.bouncycastle:bcprov-jdk18on:$bcVersion"`, or as `group`, `name` and `version`, either by key or, in a Kotlin `dependencies` block, in that order with no keys. It also reads `library("alias", "group", "name")` in a catalog that a settings script builds. What a build passes to `exclude` is left out, and so are capabilities, as in `withCapability(...)`. A version written as `$name` is read from the `def` or `val` that declares the name in the script. Any other name, such as one set with `ext` or in `gradle.properties`, counts only when every script and `gradle.properties` of the build that sets it gives it the same value. A Kotlin script reads such a name through a declaration, such as `val bcVersion: String by project`. A build is everything below its `settings.gradle` or `settings.gradle.kts`, apart from builds inside it, `buildSrc`, and source sets such as `src/test`, which hold test data. A convention plugin counts as part of the build that holds its `buildSrc`, or, in an included build such as `build-logic`, as part of every build scanned.
  - Version catalogs (`gradle/*.versions.toml`): each library under `[libraries]`, with `version.ref` read from `[versions]`.
  - Lockfiles (`gradle.lockfile`): each library Gradle resolved, including those other libraries bring in. A script's library with no known version, or one Gradle picks, such as `1.+` or a range, takes the one its directory's lockfile pins, when the lockfile pins only one. A library in a block that configures other projects, such as `subprojects { }`, or in the `buildscript` classpath does not.

## Limits

- Constants declared outside the scanned tree: those of the JDK and of libraries, of a module beside the scanned one, and of files that `.gitignore` excludes, such as generated code. The call is still reported, with the algorithm as `unknown`. To read the constants that modules share, scan the directory that holds them all.
- Telling which of two declarations a name means, when their values differ. Java has rules for some of these cases, and Shorline does not follow them. Two modules can each declare the class with its constant. The file's own package can have a class with the name of one it imports. A class can inherit a constant that has the name of one around it, or that hides another further up. A supertype in another package can have one with no modifier, which Java does not inherit. The call is reported, with the algorithm as `unknown`. Of two copies of a class, one in a file that `--exclude` leaves out does not count.
- Telling that a type outside the scanned tree declares the constant a name means. A class can inherit a constant, or a nested class, from such a type, and a package can have classes outside the tree. If the tree has another constant that the name fits, Shorline reads that one, and may name the wrong algorithm. This takes two constants of the same name.
- Names that reach a call only from a caller in another file, from a method or a changeable field of another file, or through a method that returns what another method returns. Also a local given a name in another branch of the `if` or `switch` that holds the call, or again after the call, as in a loop. The call is reported, with the algorithm as `unknown`. So is a call with more than 8 names, a local set in more than 32 places, or a name whose values take more than 64 branches, returns, names and callers to read. Where only names from callers, from enums, from tables or from constants of other files pass these limits, the call keeps the names it has without them.
- Names that calls in the same file pass in a way Shorline does not read: to a method on another object, as in `other.hash("MD5")`, to a constructor called on an object, as in `outer.new Kind("MD5")`, to a method that a subclass, or a nested or anonymous class, calls by its name alone or on `this` or `super`, through a method reference, or to a method or constructor that has another with the same number of parameters. The same goes for a method that an anonymous class declares, for a method of a Java 25 file with no class around it, for the compact constructor of a record, and for a record's component that a method of the record reads. A parameter that gets no other name is reported as `unknown`.
- Names that come through an enum in one of these ways. The call is reported as `unknown`, or keeps the names it has without the enum.
  - An enum that another file declares, or one with a constant that has a body of its own, apart from `name()`.
  - A variable that another file declares, one declared with `var` or with an interface that the enum implements, or one whose type has the name of a type parameter in the file.
  - An object that is not a plain name or a constant, as in `suite().digest`.
  - A constant that the code picks where the file does not show which: with `Suite.valueOf("NEW")`, from a field of another file, from an array or a list of constants that the file writes out, such as `List.of(Suite.NEW)`, also in a loop over it, or from a map of constants at a key that the code fixes.
  - A `private` field or parameter that the file gives a constant in a way Shorline does not read: a field set on another object, as in `copy.suite = Suite.NEW`, or a method that has another with the same number of parameters. Also a `private` field that only a framework fills, as with `@Value`.
  - A method of the enum that picks the name by the constant, when the file writes out only some of the constants. It can do so with `switch (this)`, by a field, as in `return old ? "MD5" : "SHA-256";`, in a loop over a field, by a method that it has from an interface, or from a table at an index or a key that comes from the constant. Any use of `name()`, `ordinal()` or `this` counts as that, but not `this.old`, which only names the field, nor a use in a call that stands alone, such as one that writes a log. The same goes for a field that the enum gives its value that way, as in `final String digest = NAMES[ordinal()];`.
  - A method of the enum that returns what another method returns, or one called inside a method that is itself read for what it returns. Also `toString()`, unless the enum declares it.
- Telling every way in which a method of an enum can fall back to another name when a field is `null` or empty, as in `return isBlank(digest) ? "SHA-256" : digest;`. That gives both names. Where Shorline does not see that the code asks for this alone, it counts as the constant picking the name, as above.
  - It knows `== null`, `equals("")`, a length compared with zero, and library methods such as `isEmpty`, `isBlank` and `hasText`.
  - In a `static` method that a class of the file declares, or a method of the enum itself, it looks at what the code asks. So `static boolean isBlank(String s) { return s == null || s.isEmpty(); }` gives both names, and `return s.length() == 3;` does not.
  - A method of an object with such a name, as in `quay.isEmpty()`, counts as the constant picking the name when a class of the file declares it. That is missed where the code holds the object as one of a type above that class, such as a `List` field that is given what a method returns, or a variable of a class whose getter this one replaces. The call then keeps both names.
- Names from a table at an index or a key that the code fixes, such as `NAMES[0]`, `NAMES[FIRST]`, `LIST.get(LIST.size() - 1)`, `MAP.get("new")`, `NAMES[Kind.NEW.ordinal()]` or `MAP.get(Kind.NEW.id())`. Shorline does not work out which element that is, and the others would be names the code rules out. These count as fixed too, though some can differ from run to run:
  - An index or a key that a loop sets again after the lookup, as in `key = next()`.
  - An index that the code moves on only once, as in `int i = LIST.size(); i = i - 1;`, or as a constructor does with a field of its object. One that it moves on with `i++` or `i = i + 1` where it can do so again, in a loop or from one call to the next, is not fixed.
  - An index that moves on through a parameter of a `private` method: where the method calls itself with `i + 1`, or where a setter is passed `next + 1`.
  - An index or a key that can only be one of a few that the file writes out: picked with `?:` or a `switch`, as in `NAMES[old ? 0 : 1]`, set in several branches, looked up in an array or a map of them, as in `NAMES[ORDER[i]]`, taken from a loop over them, or passed by every call of a `private` method.
  - A field of another object, as in `MAP.get(request.type)`, a field that the code sets on another object, as in `copy.next = index`, and a field that another file declares, such as an inherited one.
  - The length of an array, and an element of an array that the code fills, as with `keys[0] = name`.
  - What a method gives that is passed nothing and called on a constant, even one that reads a setting, as in `MAP.get(Config.INSTANCE.algorithm())`.
- Telling that a method always returns the same index or key, as in `MAP.get(normalize("SHA1"))`. The call then gets every name in the table, also those that the code never uses.
- Names from a table that Shorline does not read: one that another file declares, one held in a field that is not `final`, in a field of another object, or in a local set twice, one that a method returns or a `?:` picks, one filled with `add` or `put`, a copy or a view such as `new ArrayList<>(NAMES)`, `List.copyOf(NAMES)` or `Collections.unmodifiableList(NAMES)`, one made through a static import, as with `entry("new", "SHA-256")`, a table of tables, a loop over `MAP.values()`, `MAP.keySet()` or `MAP.entrySet()`, a stream over names, `forEach`, or the arguments of a method with a variable number of parameters. The call is reported as `unknown`, or keeps the names it has without the table.
- Telling that a class inherits a method from a type outside the scanned tree, and that Java runs it instead of the class's own of the same name and number of parameters. A name that the call passes is then read for the wrong method.
- Telling that a name given just before a `return` or a `throw` cannot reach a later call. It is reported with the others.
- Fields set by reflection, as a JSON or XML mapper or a dependency injector sets them, and `private` methods or constructors called that way. A `private` or `final` field is taken to hold only what its own file gives it, and a `private` method that the file calls to get only the names those calls pass.
- Setters, constructors and builders that Lombok writes, as for a class or a field marked `@Setter`, `@Data`, `@AllArgsConstructor` or `@Builder`. The name a `private` field is declared with is reported, with no mark as a default, though other code can set another. So are the names that calls in the file pass to a `private` constructor or method, though a builder that calls it can pass another.
- Reading the names a `switch` compares a parameter with. In `switch (algorithm) { case "EC": break; default: algorithm = "RSA"; }`, RSA is a default and EC is not reported.
- Module imports other than `java.base` and `java.se`, such as that of BouncyCastle's module. A call to a class the file gets only that way is not reported.
- Telling that a class of the project hides a JDK class that comes with its package or module, when the class is in a file of another name or another directory. After `import javax.crypto.*;`, a call to the project's own `Mac` in such a file is reported as the JDK's. So is a test's call to a `Mac` of the package it tests, when tests sit in a directory of their own.
- Fields of a Java 25 file with no class around its methods, when they are declared below the method that uses them or read as `this.name`. The call is reported, with the algorithm as `unknown`.
- Calls through a static import. After `import static javax.crypto.Cipher.getInstance;`, `getInstance("DES")` is not reported. A call that names its class, as `Cipher.getInstance("DES")` does, is.
- Calls written as a method reference, such as `SHA1Digest::new` or `DigestFactory::createSHA1`. They are not reported.
- Telling that a call with arguments runs a method inherited from an interface, and not the method of the same name and number of parameters in its own class. The call is read from its own class's method.
- A BouncyCastle mode, padding, `CMac`, `GMac` or `DSADigestSigner` given an engine or signer built elsewhere: the engine is reported where it is built, without the class that uses it. An RSA signer, such as `PSSSigner` or `X931Signer`, is reported too, so one signature gives two alerts. `PKCS1Encoding` over such an RSA engine is therefore reported as plain `RSA`, with RSA's transition dates.
- Telling that a `Cipher` or a BouncyCastle `PKCS1Encoding` with PKCS #1 v1.5 padding signs, as `RSA/ECB/PKCS1Padding` does when it encrypts with a private key. The call that names the padding shows neither the key nor the direction, so it is reported as encryption, with what NIST says of key transport. NIST still approves this padding for signatures.
- The padding of a bare `RSA` given to a `Cipher`. The provider picks it, and the JDK's takes PKCS #1 v1.5. The call is reported as `RSA`, with RSA's transition dates.
- A BouncyCastle class given a digest that is not built directly as its argument: one held in a variable or a field, as in `Digest d = new SHA1Digest(); new HMac(d);`, picked with `?:`, or passed through a method, such as `DigestFactory.cloneDigest(...)`. The digest is reported where it is built, as a plain hash, and the class without it. So an HMAC or a key-derivation function over SHA-1 gets a `weak-now` alert it should not, and a signature over SHA-1 is reported without its hash.
- The hash of `new SM2Engine(mode)` where the file does not show that the argument is an `SM2Engine.Mode`, as for a constant imported by its own name, a `var` or a field of another object. SM3 runs there, but the use is reported without a hash, since the argument could be a digest.
- BouncyCastle classes that take a digest and have no rule, such as `HashSP800DRBG`, `OldHMac` or `GenericSigner`. The digest is reported as a plain hash, so SHA-1 there is `weak-now`, even in the first two, where collisions do no harm.
- BouncyCastle MAC classes other than `HMac`, `CMac`, `GMac` and `Poly1305`, such as `CBCBlockCipherMac` or `KMAC`. An engine or a digest that Shorline finds, built inline as their argument, is reported on its own, and the MAC is not.
- BouncyCastle key wraps other than `AESWrapEngine`, `AESWrapPadEngine`, `DESedeWrapEngine` and `RC2WrapEngine`. `new RFC3394WrapEngine(new AESEngine())` is reported as AES, without the wrap.
- BouncyCastle modes other than CBC, CTR (`SICBlockCipher`), CFB, OFB, GCM, GCM-SIV, CCM, EAX, OCB and ChaCha20-Poly1305. With another, such as `KCTRBlockCipher` or `OpenPGPCFBBlockCipher`, only the engine is reported: `new OpenPGPCFBBlockCipher(new AESEngine())` is reported as AES.
- BouncyCastle key agreement other than DH, MQV, ECDH, ECMQV, SM2, X25519 and X448. SRP and J-PAKE, as in `SRP6Client` and `JPAKEParticipant`, are not reported, though they are quantum-vulnerable.
- BouncyCastle key pair generators other than those of RSA, DSA, DH, ElGamal, EC, Ed25519, Ed448, X25519, X448, ML-KEM, ML-DSA, SLH-DSA and Streamlined NTRU Prime.
- BouncyCastle engines other than RSA, ElGamal, AES, DES, Triple DES, RC2, RC4, ChaCha20, Blowfish, CAST5, IDEA, Skipjack, TEA, XTEA, RC5 with a 64-bit block (`RC532Engine`) and SM4. A mode, padding or MAC given one inline is reported with the algorithm as `unknown`. Given one built elsewhere, nothing is reported.
- The parts of integrated encryption built from BouncyCastle's classes. `new IESEngine(...)` is reported as ECIES or DHIES, by the key agreement it is given. Given an agreement built elsewhere, only the agreement is reported, where it is built. The KDF, the MAC and the cipher it is given are reported on their own.
- BouncyCastle's key-derivation classes that take a MAC: `KDFCounterBytesGenerator`, `KDFFeedbackBytesGenerator` and `KDFDoublePipelineIterationBytesGenerator`. Only the MAC is reported.
- Algorithms named by an OID, such as `1.2.840.113549.1.1.11`, and some names that only BouncyCastle gives, such as the GOST algorithms, `IDEAMAC`, `PBEWithSHAAndIDEA-CBC` and those of the forms of ML-DSA and SLH-DSA that hash the message first, as in `SLH-DSA-SHA2-128S-WITH-SHA256`. The call is reported, with the verdict `unknown`.
- The JDK's names for a MAC keyed from a password, such as `HmacPBESHA1` and `PBEWithHmacSHA1`, and its `SslMacMD5` and `SslMacSHA1`. The call is reported, with the verdict `unknown`.
- The curve of a BouncyCastle EC key: the curve lookup is reported on its own, and the key pair generator as EC with no curve.
- A key size that the file does not settle: one that a caller passes in, one carried by a parameter spec, as in `generator.init(new DSAGenParameterSpec(1024, 160))`, or that of a key decoded from bytes. The call is reported as `quantum-vulnerable` with no size, even when the key is under 2048 bits.
- BouncyCastle curve lookups by `getByNameLazy`, or by an OID, as in `SECNamedCurves.getByOID(oid)`, and those in the table `SSHNamedCurves`. They are not reported.
- BouncyCastle digest classes other than those of MD2, MD4, MD5, SHA-1, SHA-2, SHA-3, RIPEMD-160 and SM3, and `Blake2bDigest` and `Blake2sDigest`. One built on its own is not reported, and a class given one inline is reported without its digest.
- A digest from one of `DigestFactory`'s methods whose names end in `PRF`, such as `createSHA256PRF()`. It is not reported, and a class given one is reported without its digest.
- A verdict for SHAKE. `DigestFactory.createSHAKE128()` and `createSHAKE256()` are reported as `unknown`, and a class given one is reported without its digest. Given inline as OAEP's hash or a mask hash, they are not reported at all.
- A verdict for RIPEMD-160, BLAKE2 and SM3. `new RIPEMD160Digest()`, `new Blake2bDigest()`, `new Blake2sDigest()`, `new SM3Digest()` and the names `RIPEMD160` and `SM3` are reported as `unknown`. A BouncyCastle class given such a digest inline as the digest it hashes with is reported without it, and the digest beside it. Given inline as OAEP's hash or a mask hash, it is not reported at all.
- A verdict for SM4. `new SM4Engine()`, a mode or a MAC that runs it, such as `new CBCBlockCipher(new SM4Engine())`, and the name `SM4` are reported as `unknown`.
- A verdict for Streamlined NTRU Prime, a post-quantum KEM that is not a NIST standard. BouncyCastle's `SNTRUPrimeKeyPairGenerator`, `SNTRUPrimeKEMGenerator` and `SNTRUPrimeKEMExtractor`, and the name `SNTRUPRIME`, are reported as `unknown`.
- The curve or parameter set that a constant of `NamedParameterSpec` names, as in `generator.initialize(NamedParameterSpec.X25519)` on an XDH generator, and the one BouncyCastle's `ECNamedCurveGenParameterSpec`, `XDHParameterSpec`, `EdDSAParameterSpec`, `MLKEMParameterSpec`, `MLDSAParameterSpec` or `SLHDSAParameterSpec` names. The generator is reported without it, as `XDH` in that example.
- Whether NIST approves the curve of an `EC` finding. Each has NIST's transition dates in the CBOM, even on a curve NIST does not approve, such as `sm2p256v1` or those of GOST.
- The key exchange a `KEM.getInstance("DHKEM")` runs, the KEM of RFC 9180: ECDH on a NIST curve, X25519 or X448, by the key it is given. The call does not show which, so it is reported as `ECDH`, with the transition dates of ECDH.
- BouncyCastle KEM classes other than those of ML-KEM, Streamlined NTRU Prime, ECIES and RSA. Another, such as `NTRULPRimeKEMGenerator` or `FrodoKEMGenerator`, is not reported, and neither is its key pair generator.
- Keys built with a class other than `SecretKeySpec`, such as `DESKeySpec` or `PBEKeySpec`, and the size of a key whose bytes come from a parameter, a method or another file, or whose length is written other than as a decimal number or a name of one, such as `new byte[128 / 8]` or `new byte[0x10]`. A key's size changes no verdict, and nothing links a key to the calls that use it.
- The rest of a TLS setup: cipher suites, named groups, signature schemes, and the versions turned on with `setEnabledProtocols` or `setProtocols`. `SSLContext.getDefault()` is not listed either, and neither is a version set in another library, such as Netty or Apache HttpClient.
- The bare name `PBE`, which SunJCE takes as `PBEWithMD5AndDES`. The call is reported, with the verdict `unknown`.
- The hash of a bare `PBKDF2`, which BouncyCastle runs with SHA-1. The call is reported as PBKDF2 with no hash, and so without the note on SHA-1. One over a hash Shorline has no family for, such as `PBKDF2WithHmacGOST3411`, is `unknown`.
- One report for a password-based key named more than once: to a `SecretKeyFactory`, to `AlgorithmParameters`, and to the `Cipher` that uses the key. Each call is reported, so one use of `PBEWithMD5AndDES` can give three alerts.
- One report for a curve given to `AlgorithmParameters`, as in `parameters.init(new ECGenParameterSpec("secp256r1"))`. The call that makes the parameters is reported as `EC`, and the spec with its curve, so one use gives two alerts.
- The cipher behind `AlgorithmParameters.getInstance("GCM")` or `getInstance("PBES2")`, which run over more than one. The call is reported, with the verdict `unknown`.
- A library version set by an imported BOM, by a parent POM outside the scanned tree, or by a profile's properties. The library is reported without a version.
- A Gradle version set by a `platform(...)` BOM, by a property path such as `$versions.bc`, or by any other expression. The library is reported without a version. So is one with a rich version: `{ strictly = "1.78" }` in a catalog, or a block such as `{ version { strictly("1.78") } }` in a script. A `version { … }` block on a catalog library, or on a dependency created in another statement, is not read: the version first written is reported.
- A Gradle version that stands in for another: the `_` of the refreshVersions plugin, `%s`, `{{bcVersion}}`, or any text in coordinates changed with `.replace(...)` or `.format(...)`. The library is reported without a version. Coordinates changed in any other way after they are written, such as `"…:1.7".concat("8")` or `map.version = "1.78"`, are reported as first written. So is a version changed with `++`.
- A catalog version that a settings script replaces, as with `version("bc", "1.78")`. If the two differ, the library is reported without a version.
- A Gradle version changed while Gradle resolves, as with `resolutionStrategy.eachDependency { useVersion("1.78") }`. The declared version is reported; a `gradle.lockfile` lists the one resolved.
- A Gradle version held in a name that the build's scripts and `gradle.properties` files give two different values, even where each project sets its own. The library is reported without a version. So is one whose name is changed with an operator such as `+=`, or is a parameter, a loop variable or an imported constant. After `import static Versions.*` in a Groovy script, any name not declared there may be one.
- A Gradle version whose name is also set somewhere Shorline does not look. The version reported may not be the one Gradle takes. These places are:
  - the command line, the `gradle.properties` of your home directory, and a plugin's code;
  - a script applied from a URL, another build, a source set, a hidden directory or a path that `.gitignore` excludes, or one not named `*.gradle` or `*.gradle.kts`;
  - the rest of the build, for a project that is not in its directory, as with `includeFlat`, or that has a settings file of its own or is in a source set;
  - a computed name, as in `ext[key] = value`, or an assignment inside a string, as in `"${ext.bc = '1.78'}"`;
  - in a Kotlin script, what a block works on: a `val version` at the top of the script is not the `$version` inside `subprojects { }`, where each project has its own;
  - in `gradle.properties`, a line such as `systemProp.org.gradle.project.bc=1.78`, or a name with an escape in it.
- Gradle libraries added to a catalog with the older `alias("…").to("group", "name")`. Those with one string, `to("group:name:version")`, are found.
- Gradle libraries in a `dependencySet` of Spring's dependency management plugin. One that a script also declares itself is reported, without the version set there.
- A Gradle version joined on from a variable, such as `"org.bouncycastle:bcprov-jdk18on:" + bcVersion`. The library is reported without a version.
- Gradle coordinates held whole in a variable such as `"$coordinates"`, or with a name Shorline cannot work out, such as `"org.bouncycastle:$module:1.78"` in a loop or `"org.bouncycastle:bcprov-" + jdk`. The same goes for coordinates held in a constant in `buildSrc` or a plugin's code, such as `implementation(Deps.bc)`.
- A Groovy slashy string, `/…/`, that runs over several lines. It is read as code. A version set after it may not be seen, so a library is reported without a version or with an earlier one. A `'''`, `"""` or `\/*` in the string can hide the libraries after it.
- Telling a library that a Gradle build uses from one that only a rule names, as with `replacedBy(...)`, `withModule(...)` or `substitute(...)`. Both are reported.
- Libraries that other dependencies bring in, unless a `gradle.lockfile` lists them.
- A build file in an encoding other than UTF-8. It is skipped with a warning. If it is a Gradle script, a version written as `$name` elsewhere in its build is known only from a `def` or `val`. `gradle.properties` is read as ISO 8859-1, as Gradle reads it.

## Security

Report a security problem in private, not in an issue: [SECURITY.md](https://github.com/userepo/shorline/blob/main/SECURITY.md) says how.

## License

Apache-2.0. See [LICENSE](LICENSE).
