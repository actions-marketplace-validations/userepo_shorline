# Accuracy

How often Shorline is right, measured by hand on public Java projects. This folder holds the method, the projects, the scripts and, once the run is done, the labels and the results. Everything here was fixed before any new project was scanned: the rules for labels, the projects and their commits, and the seed of every random draw.

## What is measured

| Number | Question |
| --- | --- |
| Precision of calls that alert, outside test code | Is a call Shorline flags really that call, with that algorithm and verdict? This is the headline. |
| Precision of calls that alert, in test code | The same, in code that does not ship |
| Precision of calls rated `fine` | Is a call Shorline lets pass really that call? A wrong one is a missed alert |
| Recall, found | Of the crypto calls in the code, how many does Shorline report at all? |
| Recall, named | How many does it report with the right algorithm? |
| Why calls are missed | What a fix would gain |

- **Calls that alert** are the calls with the verdict `weak-now` or `quantum-vulnerable`: the results in the SARIF file, and what `--fail-on quantum-vulnerable` counts.
- **The aim** is at least 90% precision for calls that alert outside test code, pooled over the new projects. Recall has no aim; it is reported as measured.
- **Not measured:** calls whose algorithm Shorline cannot read (`unknown`), name constants, keys built from bytes, TLS contexts that ask for no retired version, and libraries found in build files. They get no precision number.

## The projects

[projects.tsv](projects.tsv) lists each project with its commit and its test directories. Each project has a role:

| Role | Meaning |
| --- | --- |
| `known` | Used while Shorline was written. Its numbers flatter Shorline, so they are reported apart and never as the headline |
| `first` | New. Scanned first; its results may lead to fixes |
| `held-back` | New. Not scanned until any fixes are released, so the numbers after a fix come from code no fix was made for |
| `reserve` | New. Scanned only if the held-back projects fall short of the aim after a second round of fixes |

The headline is all new projects when the first results lead to no fixes. When they do, the headline is the held-back projects on the release with the fixes, with the earlier numbers beside it, and the first projects scanned again are marked as seen during the fixes.

Each commit is the head of the project's default branch when the list was made, early on 11 Dec 2026 (UTC), or, for the known projects, the commit already in use.

## Test code

Code for tests, examples, samples and benchmarks is test code. A path is test code when it lies below one of these directories:

- In every project: `**/src/test*/`, `**/src/it/`, `**/src/integration-test/`, `**/src/integrationTest/` and `**/src/jmh/`.
- The directories listed for the project in `projects.tsv`, chosen from each project's file list before any scan.

A pattern matches one directory per part, from the repository's root: `*` matches within a part, and `**` any number of parts.

## Precision

**What is checked.** One call is one place in one file, with the algorithm Shorline gives it. For each project and each build of Shorline, `score.py draw` takes:

| Group | Calls | At most |
| --- | --- | --- |
| `alert` | Calls that alert, outside test code | 50 |
| `alert-test` | Calls that alert, in test code | 15 |
| `fine` | Calls rated `fine`, outside test code | 15 |
| `weak-now` | Every `weak-now` call outside test code that `alert` did not take | All |

- A wrong `weak-now` call is a wrong high-severity alert, so every one is checked. Those that `alert` did not take get a table of their own and stay out of the numbers for `alert`.
- Calls that alert come from the SARIF file. Calls rated `fine` come from the CBOM, from components whose confidence is `high` or `default`: a default names the algorithm the code passes unless it is given another. The CBOM also lists keys built from bytes, as components whose asset type is `related-crypto-material`; `score.py` leaves those out, since a key spec is counted apart by hand. And it lists name constants; `score.py` tells a call from a constant by its snippet: in a call, the symbol's last name is followed by `(`, such as `getInstance` for `Cipher.getInstance`, or `SHA256Digest` for `new SHA256Digest`, written with or without its package. It stops when an occurrence has no symbol or snippet, or when the snippet contradicts its component, such as a call in a component that holds only constants.
- **The draw is by hash,** so anyone can repeat it in any language. Items are sorted by the SHA-256, in hex, of the seed, a purpose and the item's key, joined by `|`, and the first are taken. The seed is in `score.py`.
  - A call's key is its project, path, line, SARIF rule (`fine` for a call rated `fine`) and algorithm, joined by `|`, with `|2`, `|3` and so on added to repeats in the order of the SARIF file, or of the CBOM for calls rated `fine`. Its purpose is `precision`. Its id is the first 12 hex digits of the SHA-256 of its build and key, joined by `|`.
  - A file's key is its path, and its purpose is `files|PROJECT|GROUP`.
  - The second labeler's tenth is drawn over the calls' ids with the purpose `check`, and over the files' paths with `check|PROJECT`. It takes a tenth, rounded up, of all the calls drawn for one project and build, whatever their group, and a tenth, rounded up, of the files drawn for the project.

**Labels.** Each call drawn gets one:

| Label | When |
| --- | --- |
| `correct` | All three hold: the line calls or builds the API the finding names, with the real class (`java.security`, `javax.crypto`, `javax.net.ssl` or `org.bouncycastle`, by import or by full name); the algorithm or protocol is the one the code selects; and the verdict is the one Shorline's policy gives it as the code uses it |
| `wrong` | Anything else, with a reason: `class` (a class of the same name from another package), `algorithm`, `verdict`, `repeat` (an exact repeat of another finding) or `other` |
| `uncertain` | The labeler cannot settle it. The second labeler settles it, giving a reason if it is wrong; if neither can, it counts as wrong, with the reason `unsettled` |

- **One call may give several findings,** such as the agreement, KDF and cipher of one integrated-encryption engine. Each is judged alone; only an exact repeat is a double count.
- **Details** (key size, curve, mode, padding, digest) are scored apart: `right`, `wrong` (any detail wrong) or `none` (none reported).
- **A protocol is judged by the version the code asks for,** not by what a JDK then runs: current JDKs turn retired versions off for a client, and do not limit a server by the name.
- **The policy is not on trial.** Precision covers finding the call and applying the policy as written. The labels give the algorithm of every call checked, for anyone who disputes the policy itself.

**Two rules on verdicts,** since the same hash can be weak in one place and not in another:

| Case | Label |
| --- | --- |
| A broken hash that the code passes, as an object or a name, to a construction the policy rates as not weak when named, such as HMAC, a key-derivation function or PBKDF2 | `wrong`: Shorline contradicts its own policy, since `PBKDF2WithHmacSHA1` by name is not weak |
| A broken hash used as a plain digest, for any purpose, such as SHA-1 for a cache key; a hash the code feeds into a loop of its own counts as this | `correct`, with a note. It is still SHA-1 in the inventory, and the notes show how many alerts a team would likely dismiss |

## Recall

Ground truth cannot come from Shorline, so it comes from reading files.

**What counts as a call that selects an algorithm:**

| Counts | Examples |
| --- | --- |
| `getInstance` on a JDK class that runs or prepares a crypto operation | `AlgorithmParameterGenerator`, `AlgorithmParameters`, `Cipher`, `KDF`, `KEM`, `KeyAgreement`, `KeyFactory`, `KeyGenerator`, `KeyPairGenerator`, `Mac`, `MessageDigest`, `SecretKeyFactory`, `Signature` |
| A JDK spec built with a curve or parameter-set name | `new ECGenParameterSpec("secp256r1")`, `new NamedParameterSpec("X25519")` |
| A curve looked up in a BouncyCastle table | `ECNamedCurveTable.getParameterSpec`, `CustomNamedCurves.getByName` and the other `*NamedCurves` classes |
| Building a class of `org.bouncycastle.crypto` or `org.bouncycastle.pqc.crypto` that runs an algorithm | Engines, digests, signers, agreements, key-derivation functions, MACs, key-pair generators |
| A BouncyCastle call that takes an algorithm's name as a string | `new JcaContentSignerBuilder("SHA256withRSA")` |

Counted apart, by kind, and not in recall:

| Kind | Why |
| --- | --- |
| `key-spec`: `SecretKeySpec` and other key and parameter specs | They label a key or carry parameters; the call that uses them selects the algorithm and is counted |
| `tls` | It selects a protocol and not an algorithm. A call that asks for a retired version alerts, so its alert is checked for precision like any other |
| `random`, `keystore`, `certificate` | Outside what Shorline looks for today |
| `config`: algorithms named only in configuration, XML or JSON | The same |
| `other`: any other use of cryptography the labeler notes | Recorded so nothing seen is lost; the note says what it is |

**The method:**

1. **Candidates,** outside test code and outside hidden directories, which Shorline skips by design, found by plain text search that shares no code with Shorline:
   - `likely`: files whose text matches one of the kinds of call above.
   - `other`: the rest of the files that mention `java.security.`, `javax.crypto.` or `org.bouncycastle.`, or call any `getInstance(`.
2. **Sample:** 25 `likely` and 10 `other` files for each project, drawn by hash, or all of a group that has fewer.
3. **Label first.** The labeler reads each file and lists every call that counts, whether Shorline has a rule for it or not. Only then does the labeler open Shorline's output for that file. A call's line is the line where its expression starts, as Shorline reports it: for `MessageDigest` on one line and `.getInstance("SHA-1")` on the next, the line of `MessageDigest`, though javac's errors and stack traces give the line of `.getInstance`.
4. **Found:** Shorline reports something at that line. **Named:** it reports the right algorithm there. A wrong algorithm counts as found, not named. `score.py score --scans` checks every `found` against the scan of its build.
5. **Covered:** each call is also marked as going through an API that Shorline's README says it reads, or not. Recall is given over all calls and over covered calls.
6. **Weights.** The groups are sampled at different rates, and calls in `other` files are mostly ones Shorline has no rule for, so mixing them unweighted would flatter recall. Each file stands for the files of its group that were not read: its weight is the group's size over the number read.
7. **Pooled recall** is the weighted calls found over the weighted calls, summed over the projects. A project with more calls counts for more. Its 95% interval comes from drawing the files again with replacement, inside each project and group, 2,000 times by hash.
8. **Each call not named gets a cause:** `other-file` (a constant in another file), `parameter` (a parameter or field), `config`, `no-rule`, `name-missing` (a name Shorline's tables lack), `wrong-name`, `wrapper` (the project's own method), `not-read` (a file Shorline skipped) or `bug`.

## The second labeler

- A random tenth of each project's calls and files, drawn by hash, goes to a second labeler, who labels them without seeing the first labels.
- The second labeler also settles every call labeled `uncertain`.
- The results give the share of labels on which the two agree, over the blind tenth only. If they disagree on more than 5% of the calls labeled `correct`, or of those labeled `wrong`, the first labeler labels every call of that kind again.

## Reading the results

- Counts are always given. A percentage is given only for 20 calls or more.
- Pooled precision is over the calls drawn, with no weights: a project with 2,000 alerts adds its 50 drawn calls, as one with 50 alerts does. Pooled recall, by contrast, is weighted.
- Pooled precision has a 95% Wilson interval. It treats calls as independent; calls in one project repeat patterns, so the true uncertainty is wider.
- Recall covers the files the text searches match. Crypto reached only through a project's own wrapper classes in other files is outside it.
- Where a project passes algorithm names through fields or parameters, "found" is high and "named" much lower. Both are reported.
- Every result names the Shorline build and each project's commit.
- **The tables end with a receipt:** the SHA-256 of `score.py`, `projects.tsv`, each label file and, with `--scans`, each binary and scan in the folders given. The same files give the same tables, so anyone holding them can tell the tables are theirs. Text files are hashed with CRLF line ends read as LF, as git stores them. A scan run again with the same binary at the same commit gives the same SARIF file. The CBOM's hash leaves out its serial number and timestamp, which change on every scan, and is taken over its JSON with sorted keys and no spaces.

## Running it

1. Download the Shorline release to measure and check it against the release's `SHA256SUMS`.
2. Clone and scan, into one folder for each build. `run.sh` also writes the binary's version and SHA-256 beside the scans, and refuses a folder that holds another binary's scans. The clones and scans stay outside the repository; the examples keep them in `../accuracy-run`:

   ```sh
   bash accuracy/run.sh path/to/shorline ../accuracy-run/clones ../accuracy-run/scans-0.1.0-rc.2 keycloak web3j
   ```

3. Draw each project's sample into `labels/`:

   ```sh
   python3 accuracy/score.py draw keycloak --scans ../accuracy-run/scans-0.1.0-rc.2 --clones ../accuracy-run/clones
   ```

4. Label `precision.tsv`. Read each file in `files.tsv`, list its calls and other uses in `recall.tsv`, and write its number of calls in `calls`, 0 for none. A file whose `calls` is empty counts as not read.
5. Add the calls labeled `uncertain` to the second labeler's file, who then fills in the three `second-*.tsv` files:

   ```sh
   python3 accuracy/score.py uncertain
   ```

6. Check the labels and print the tables, with `--scans` once for each build's folder:

   ```sh
   python3 accuracy/score.py score --scans ../accuracy-run/scans-0.1.0-rc.2
   ```

The scripts need bash, git and Python 3.10 or later, with no packages. `python3 accuracy/test_score.py` runs the tests of `score.py`.

## Label files

All are tab-separated, with a header line, in `labels/`. An empty field keeps its tab, at the end of a row too, so an editor must not strip trailing whitespace from these files.

| File | One row for | Columns |
| --- | --- | --- |
| `precision.tsv` | Each call drawn | `id`, `project`, `build`, `group`, `path`, `line`, `rule`, `symbol`, `algorithm`, `sarif_rule` (or `fine`), `label`, `reason`, `details`, `note` |
| `files.tsv` | Each file drawn | `project`, `group`, `candidates` (the group's size), `path`, `calls` (the number of `call` rows for the file in `recall.tsv`, the same for every build) |
| `recall.tsv` | Each call or use listed by hand | `project`, `build`, `path`, `line`, `kind` (`call` or a kind counted apart), `api`, `algorithm`, `covered`, `found`, `named`, `cause`, `note` |
| `second-precision.tsv` | Each call the second labeler checks | `id`, `project`, `build`, `path`, `line`, `rule`, `symbol`, `algorithm`, `sarif_rule`, `label`, `reason`, `note` |
| `second-files.tsv` | Each file the second labeler reads | `project`, `path`, `calls` |
| `second-recall.tsv` | Each call or use the second labeler lists | `project`, `path`, `line`, `kind`, `api`, `algorithm` |

`draw` fills in everything but the labels. The files depend only on the commit, so a project scanned again with a later build keeps its files, and its calls get rows in `recall.tsv` for that build.
