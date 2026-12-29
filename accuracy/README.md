# Accuracy

How often Shorline is right, measured by reading the code of public Java projects. The reading was automated: see [The second labeler](#the-second-labeler). This folder holds the method, the projects, the scripts, the labels and the results. The method was fixed before any new project was scanned: the rules for labels, the projects and their commits, and the seed of every random draw. The few changes made since are listed under [Changes after the first scan](#changes-after-the-first-scan).

## Results at 0.1.0-rc.5

**Every alert checked outside test code is correct: 36 of 36 in the three held-back projects, with a 95% interval of 90.4% to 100%.** That is the headline, and the aim is 90%. The held-back projects are Jenkins, Netty and NiFi, which were not scanned until the first fixes were released; [The projects](#the-projects) has the others and their roles. Three things to know before using the headline:

- **Five of the 36 use a key under 2048 bits that Shorline does not call weak.** They are RSA and DH calls in Jenkins: `UsageStatistics` lines 136 and 308, and `Connection` lines 168, 174 and 186. Shorline cannot read their size, so it rates them `quantum-vulnerable`, which is what its policy says for an unknown size. Counted as wrong, they leave 31 of 36, or 86.1% (71.3% to 93.9%), which is below the aim.
- **These projects are no longer unseen code.** Their first scan, at 0.1.0-rc.3, gave 32 of 32. They were then scanned with each fix, to see what it changed, and this is the second time they are measured. The fixes added four alerts in Netty, and those had been read in the source before the fixes were released.
- **No person checked the labels.** Both labelers were automated: see [The second labeler](#the-second-labeler).

A sample with no wrong call shows that precision is high. It does not show that Shorline is never wrong.

| Item | Value |
| --- | --- |
| Build | `v0.1.0-rc.5`, the released Windows binary, checked against the release's `SHA256SUMS` |
| 0.1.0 | Not measured again. A build of the 0.1.0 source reports the same findings in all 14 projects: its CBOM, SARIF and summary files differ from those of 0.1.0-rc.5 only in the version, the serial number and the time |
| 0.1.1 | Not measured again. It changes only what Shorline says about NIST: the text of 15 rules in the SARIF file, and the `shorline:nist-transition` property of six algorithms in the CBOM. It reports the same findings as 0.1.0 |
| 0.2.0-rc.1 | Measured again, on code already seen, so its figures stand beside the headline and are not part of it: see [0.2.0-rc.1, measured again](#020-rc1-measured-again) |
| 0.2.0 | Not measured again on these projects. A build of the 0.2.0 source reports the same findings as 0.2.0-rc.1 in all 14 projects: its CBOM, SARIF and summary files differ from those of 0.2.0-rc.1 only in the version, the serial number and the time |
| 0.3.0-rc.1 | Measured on three projects no build had seen, and again on these 14. Its figures stand beside the headline: see [0.3.0-rc.1, measured on unseen code](#030-rc1-measured-on-unseen-code) |
| 0.3.0 | Not measured again. A build of the 0.3.0 source reports the same findings as 0.3.0-rc.1 in these 14 projects and the three unseen ones: its CBOM, SARIF and summary files differ from those of 0.3.0-rc.1 only in the version, the serial number and the time |
| Projects | 14, each at its commit in [projects.tsv](projects.tsv) |
| Calls checked for precision | 408: 164 that alert outside test code, 134 that alert in test code, 110 rated `fine` |
| Files read for recall | 328 outside test code, holding 380 calls |
| Every table the script prints | [results.md](results.md), for every build measured and each project, with the SHA-256 of every file it comes from |

### Precision

Alerts outside test code. In the new projects, the draw took every one.

| Projects | Checked | Correct | 95% interval | Places in the code | Defaults among them |
| --- | ---: | ---: | --- | ---: | ---: |
| **Held-back, measured a second time: the headline** | 36 | 36 | 90.4% to 100% | 34 | 2 |
| Reserve: Tomcat, measured for the first time | 6 | 6 | - | 5 | 0 |
| First: seven projects whose scans led to fixes | 67 | 67 | 94.6% to 100% | 66 | 8 |
| All new projects | 109 | 109 | 96.6% to 100% | 105 | 10 |
| Known: used while Shorline was written | 55 | 55 | 93.5% to 100% | 50 | 1 |

- **Without the defaults,** 34 of 34 are correct in the held-back projects (89.8% to 100%), and 99 of 99 in all new projects (96.3% to 100%).
- **With RSA, DSA and DH keys the source shows to be under 2048 bits counted as wrong,** all new projects have 104 of 109, or 95.4% (89.7% to 98.0%). The five are the Jenkins calls above.
- **Two of the 10 defaults lack the mark that says so.** Both are in CAS, where Lombok writes the setter that can change the name. One finding in WildFly Elytron has the mark and is no default: in PicketBox mode, the code replaces any name a setter gave.
- **The first labeler could not settle seven of the 36 at 0.1.0-rc.3.** The second labeler did, so these rest on that one judgment. All are RSA or DH calls in Jenkins, the five above among them. The other two, `Connection` lines 176 and 178, use a key whose size the other side of the exchange picks.
- **Most `weak-now` alerts are plain digests.** In all new projects, 51 of the 109 alerts are `weak-now`, and 40 of those are MD2, MD5 or SHA-1 used as a plain digest. They are correct by the rules below, and a team may still dismiss some of them, such as a checksum.

The other groups:

| Calls | Projects | Checked | Correct | 95% interval |
| --- | --- | ---: | ---: | --- |
| Alert, in test code | Held-back | 31 | 31 | 89.0% to 100% |
| Alert, in test code | All new | 119 | 119 | 96.9% to 100% |
| Alert, in test code | Known | 15 | 15 | - |
| Rated `fine`, outside test code | Held-back | 31 | 31 | 89.0% to 100% |
| Rated `fine`, outside test code | All new | 88 | 88 | 95.8% to 100% |
| Rated `fine`, outside test code | Known | 22 | 22 | 85.1% to 100% |

- **One alert in test code decodes a 1024-bit key written in its file,** in Jenkins. Counted as wrong, it leaves 118 of 119 in all new projects.
- **Details,** such as key size, curve and mode, over all 408 calls checked: 139 right, none wrong, 269 not reported.

### Recall, outside test code

**In the new projects, Shorline finds 95.3% of the calls and names the algorithm of 60.5%.**

Every share of recall on this page is weighted: a file stands for the files of its group that were not read. So a share can differ from what the counts beside it give, by up to 6 points for the known projects.

| Projects | Files read | Calls | Found | Share found | 95% interval | Named | Share named | 95% interval |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- |
| Held-back | 81 | 96 | 92 | 95.5% | 90.1% to 100% | 65 | 67.2% | 54.6% to 80.8% |
| First | 167 | 182 | 174 | 95.3% | 90.9% to 98.7% | 107 | 58.7% | 47.3% to 69.4% |
| All new, with Tomcat | 266 | 294 | 281 | 95.3% | 92.1% to 98.1% | 179 | 60.5% | 52.9% to 68.6% |
| Known | 62 | 86 | 73 | 84.5% | 73.8% to 93.8% | 38 | 49.7% | 32.8% to 66.9% |

- **Covered APIs:** in the files read, Shorline found every call that goes through an API the README of 0.1.0-rc.5 says it reads: all 92 in the held-back projects, and all 281 in all new ones. It named 65 of the 92 (70.4%) and 179 of the 281 (63.5%).
- **A call found but not named is still in the report.** Over all 14 projects there are 137: 133 have the algorithm `unknown` and no alert, two are reported with some of their names, and two in web3j with only the digest of a PBKDF2 call.
- **Eight of the 179 calls named in the new projects are named only by a default,** one of them in a held-back project.
- **In Tomcat and CAS, 12 of the 38 files were read after Shorline's output for their drawn calls had been seen:** see [Changes after the first scan](#changes-after-the-first-scan).

Why calls were not named:

| Cause | Held-back | First | Tomcat | Known |
| --- | ---: | ---: | ---: | ---: |
| `parameter`: the name comes from a parameter or a field | 27 | 58 | 8 | 31 |
| `no-rule`: Shorline has no rule for the API | 4 | 8 | 1 | 15 |
| `other-file`: the name is a constant in another file or library | 0 | 9 | 0 | 2 |
| All | 31 | 75 | 9 | 48 |

### By project

Counts only. Every call checked for precision is labeled `correct`.

| Project | Role | Alerts checked | In test code | Rated `fine` | Files read | Calls listed | Found | Named |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Jenkins | held-back | 16 | 2 | 15 | 26 | 45 | 44 | 35 |
| Netty | held-back | 9 | 14 | 3 | 20 | 18 | 18 | 10 |
| NiFi | held-back | 11 | 15 | 13 | 35 | 33 | 30 | 20 |
| Tomcat | reserve | 6 | 6 | 3 | 18 | 16 | 15 | 7 |
| Spring Security | first | 9 | 15 | 15 | 35 | 32 | 29 | 20 |
| Kafka | first | 4 | 8 | 3 | 18 | 16 | 16 | 6 |
| MINA SSHD | first | 2 | 15 | 4 | 20 | 10 | 9 | 9 |
| CXF | first | 11 | 10 | 3 | 24 | 29 | 29 | 13 |
| PDFBox | first | 2 | 9 | 8 | 15 | 15 | 14 | 10 |
| WildFly Elytron | first | 31 | 15 | 15 | 35 | 61 | 58 | 35 |
| CAS | first | 8 | 10 | 6 | 20 | 19 | 19 | 14 |
| Keycloak | known | 50 | 15 | 15 | 35 | 50 | 42 | 28 |
| web3j | known | 3 | 0 | 7 | 14 | 14 | 11 | 8 |
| jjwt | known | 2 | 0 | 0 | 13 | 22 | 20 | 2 |

An alert for RSA or ECDSA is no defect in a project: both are normal choices today. It marks what has to change before a quantum computer can break them.

### 0.2.0-rc.1, measured again

**The headline above stays that of 0.1.0-rc.5.** 0.2.0-rc.1 was measured on the same 14 projects at the same commits, by the rules for a project scanned again. Every project had been seen by then, and some changes in 0.2.0 were written from calls that 0.1.0-rc.5 missed in them, so no figure here is one of unseen code.

| Item | Value |
| --- | --- |
| Build | `v0.2.0-rc.1`, the released Windows binary, checked against the release's `SHA256SUMS` and its build attestation |
| Alerts | The same 463 results in the 14 SARIF files as at 0.1.0-rc.5, with the same messages. The rules around them differ: four are new, and 15 have new text |
| New in the CBOMs | 21 findings that 0.1.0-rc.5 did not list, all `fine` apart from two `unknown` BLAKE2b digests: 7 Argon2, 7 PBKDF2, 3 scrypt, 2 BLAKE2b, a concatenation KDF and an HMAC. Three of them take the place of a digest listed alone at the same line, as `new PKCS5S2ParametersGenerator(new SHA256Digest())` is now PBKDF2 over SHA-256 and no longer SHA-256 |
| Changed in the CBOMs | Six `SecretKeyFactory` calls with a PBKDF2 name, `unknown` at 0.1.0-rc.5, are `fine`. One name constant in jjwt, `EcdhKeyAlgorithm.XDH_JCA_NAME`, whose value is `XDH`, is listed as XDH and no longer as ECDH |
| Calls checked for precision | 412. The labels of 391 were copied, since nothing about the call changed; 21 were labeled anew. Of those, 7 changed only in NIST's text in the CBOM, and one in web3j because another finding on its line changed |

**Precision.** The alerts are the calls of 0.1.0-rc.5, so the draw took the same ones. Each has the label it had there, copied or given anew:

| Calls | Projects | Checked | Correct | 95% interval |
| --- | --- | ---: | ---: | --- |
| Alert, outside test code | Held-back | 36 | 36 | 90.4% to 100% |
| Alert, outside test code | All new | 109 | 109 | 96.6% to 100% |
| Alert, outside test code | Known | 55 | 55 | 93.5% to 100% |
| Alert, in test code | All new | 119 | 119 | 96.9% to 100% |
| Rated `fine`, outside test code | Held-back | 33 | 33 | 89.6% to 100% |
| Rated `fine`, outside test code | All new | 91 | 91 | 95.9% to 100% |
| Rated `fine`, outside test code | Known | 23 | 23 | 85.7% to 100% |

- **Two findings are marked as defaults that are none.** One is the alert in WildFly Elytron, as at 0.1.0-rc.5. The other is a call rated `fine` in NiFi: it takes `PBKDF2WithHmacSHA1` unless the key file names another hash, and the other names are in a map in the same file, so no other code can set one.
- **Details** over all 412 calls checked: 145 right, none wrong, 267 not reported.

**Recall.** In the new projects, Shorline finds 97.7% of the calls and names the algorithm of 62.9%, against 95.3% and 60.5% at 0.1.0-rc.5:

| Projects | Calls | Found | Share found | 95% interval | Named | Share named | 95% interval |
| --- | ---: | ---: | ---: | --- | ---: | ---: | --- |
| Held-back | 96 | 95 | 99.0% | 97.4% to 100% | 68 | 70.7% | 58.3% to 83.5% |
| First | 182 | 178 | 97.4% | 93.8% to 100% | 111 | 60.7% | 49.3% to 71.1% |
| All new, with Tomcat | 294 | 288 | 97.7% | 95.3% to 99.5% | 186 | 62.9% | 55.5% to 70.7% |
| Known | 86 | 74 | 85.1% | 74.4% to 94.6% | 41 | 51.6% | 35.2% to 68.7% |

- **The seven calls found in the new projects that 0.1.0-rc.5 missed** are four Argon2 calls, two BLAKE2b digests and a PBKDF2 call through BouncyCastle's class, in NiFi, Spring Security and MINA SSHD. All seven are named. Shorline reports the four Argon2 calls without their type, which the method counts as a detail.
- **Covered APIs:** Shorline found every call that goes through an API the README of 0.2.0-rc.1 says it reads: 288 of 288 in all new projects, of which it named 186 (64.4%).
- **Why calls were not named:** `no-rule` falls from 13 to 6 in the new projects, and from 15 to 12 in the known ones. `parameter` (93 in the new projects) and `other-file` (9) do not change.
- **The second labeler** checked 49 calls of this build without the first labels, and agreed on all 49.

### 0.3.0-rc.1, measured on unseen code

**In three projects that no build had seen, all 35 alerts checked outside test code are correct, with a 95% interval of 90.1% to 100%.** They are WxJava, Hutool and ShardingSphere, chosen by [a rule written beforehand](#the-unseen-projects). These are all the alerts outside test code in the three projects. They are few, and no person checked the labels.

The 14 projects were measured again too. The changes in 0.3.0 were picked from calls that 0.2.0-rc.1 could not name there, so their figures flatter it. The headline above stays that of 0.1.0-rc.5.

| Item | Value |
| --- | --- |
| Builds | `v0.3.0-rc.1` and, for the unseen projects, `v0.2.0` as well: the released Windows binaries, checked against each release's `SHA256SUMS` and build attestation |
| Alerts, test code included | 534 results in the 14 SARIF files, up from 463 at 0.2.0-rc.1. In the unseen projects, 65, up from 59 at 0.2.0 |
| Calls checked for precision | 542, 76 of them in the unseen projects. All are labeled correct. The labels of 379 were copied, since nothing about the call changed; 163 were labeled anew |

**It meets [the conditions for 0.3.0](#what-030-has-to-meet):**

| Condition | Result |
| --- | --- |
| No new finding is wrong | All 71 are correct: 64 in the 14 projects and 7 in the unseen ones. No mark as a default is off on any of them |
| The marks and names of calls that do not alert are right too | 52 calls that do not alert were read for `marks.tsv`: 50 new, one whose mark changed and one whose mark could not be told. None has a wrong mark, and the 23 names checked there are right |
| At least 90% of the alerts in the unseen projects are correct | 35 of 35 |
| No call loses a name | Four findings of `EC` are gone, three in Keycloak and one in Hutool. Each is now reported with its curve, as `EC-secp256r1` or `EC-sm2p256v1`, which is no loss |

So nothing had to be fixed, and the project kept in reserve, Spring Boot, was not scanned. These projects did show one wrong sentence in the main README, on BouncyCastle's MACs: see the covered APIs below. Correcting that text changes no finding, so it is no fix that sends a build to the reserve project. A rule for the class would be one, so it waits for a later version.

**Precision:**

| Calls | Projects | Checked | Correct | 95% interval |
| --- | --- | ---: | ---: | --- |
| **Alert, outside test code** | **Unseen** | 35 | 35 | 90.1% to 100% |
| Alert, outside test code | Held-back | 44 | 44 | 92.0% to 100% |
| Alert, outside test code | All new | 138 | 138 | 97.3% to 100% |
| Alert, outside test code | Known | 55 | 55 | 93.5% to 100% |
| Alert, in test code | Unseen | 16 | 16 | - |
| Alert, in test code | All new | 128 | 128 | 97.1% to 100% |
| Rated `fine`, outside test code | Unseen | 25 | 25 | 86.7% to 100% |
| Rated `fine`, outside test code | All new | 99 | 99 | 96.3% to 100% |
| Rated `fine`, outside test code | Known | 23 | 23 | 85.7% to 100% |

"All new" leaves out the unseen projects, here and below. The table leaves out 23 of the 542 calls: 15 alerts in test code of the known projects, and eight in the [groups](#precision-1) `weak-now` and `new`. [results.md](results.md) has them.

- **Six of the 35 alerts in the unseen projects are defaults.** Without them, 29 of 29 are correct (88.3% to 100%). In all new projects, 26 of the 138 are defaults, up from 10 of 109, since 0.3.0 reports more names that other code can change.
- **Another six of the 35 are plain digests,** MD5 or SHA-1, which a team may dismiss, such as one that places keys on a hash ring. The 35 alerts are at 33 places in the code, since two calls in Hutool give two alerts each.
- **With RSA, DSA and DH keys the source shows to be under 2048 bits counted as wrong,** all new projects have 133 of 138, or 96.4% (91.8% to 98.4%). The five are the Jenkins calls above. None of the 35 in the unseen projects is shown to use such a key.
- **In test code, four alerts use such a key:** the one in Jenkins, two in Tomcat and one in Hutool. Counted as wrong, they leave 125 of 128 in all new projects and 15 of 16 in the unseen ones.
- **Three older marks are still off:** the two in CAS that lack the mark, and the one in WildFly Elytron that is no default. The fourth, in NiFi, is now right.
- **Details** over all 542 calls checked: 222 right, none wrong, 320 not reported.

**Recall.** In the unseen projects, Shorline finds 86.6% of the calls and names the algorithm of 67.0%, against 62.9% at 0.2.0. It finds less there than in the other new projects:

| Projects | Build | Calls | Found | Share found | 95% interval | Named | Share named | 95% interval |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | --- |
| **Unseen** | 0.2.0 | 97 | 84 | 86.6% | 76.1% to 94.6% | 61 | 62.9% | 47.7% to 80.4% |
| **Unseen** | 0.3.0-rc.1 | 97 | 84 | 86.6% | 76.1% to 94.6% | 65 | 67.0% | 52.7% to 81.6% |
| Held-back | 0.3.0-rc.1 | 96 | 95 | 99.0% | 97.4% to 100% | 70 | 73.1% | 62.4% to 85.3% |
| First | 0.3.0-rc.1 | 182 | 178 | 97.4% | 93.8% to 100% | 124 | 68.6% | 58.7% to 78.0% |
| All new, with Tomcat | 0.3.0-rc.1 | 294 | 288 | 97.7% | 95.3% to 99.5% | 206 | 70.2% | 63.1% to 77.4% |
| Known | 0.3.0-rc.1 | 86 | 74 | 85.1% | 74.4% to 94.6% | 45 | 57.8% | 40.9% to 75.9% |

- **The gain on unseen code is small:** four calls, all in one file of Hutool and all named only by a default. In all new projects, 20 more calls are named than at 0.2.0-rc.1, and 15 of the 206 are named only by a default.
- **The 13 calls missed in the unseen projects** go through classes and methods Shorline has no rule for: nine in Hutool and four in WxJava. Most look up a curve, hold a cipher's parameters, or use SM3 or SM4 through BouncyCastle's classes.
- **Covered APIs:** Shorline found 84 of the 86 calls in the unseen projects that go through an API the README of 0.3.0-rc.1 says it reads, and named 65. The two it missed are BouncyCastle's `CBCBlockCipherMac` in Hutool: that README says it finds BouncyCastle's MACs, but it has no rule for this one. In all new projects it found all 288, and named 206.
- **Why calls found in the unseen projects were not named:** 18 take the name from a parameter or a field, and one goes through the project's own method.
- **Most of the calls in the unseen projects were listed after Shorline's output for some of them had been seen.** 31 of the 76 files, which hold 73 of the 97 calls, were read after its output for their drawn calls had been seen. And 42 files were read in full only after its output for all their calls had been seen, which added no call: see [Changes after the first scan](#changes-after-the-first-scan).
- **The second labeler** checked 64 calls of this build without the first labels, and agreed on all 64.

The unseen projects one by one, with the calls named at 0.2.0 beside those at 0.3.0-rc.1:

| Project | Alerts checked | In test code | Rated `fine` | Files read | Calls listed | Found | Named at 0.2.0 | Named |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WxJava | 17 | 15 | 15 | 30 | 44 | 40 | 39 | 39 |
| Hutool | 11 | 1 | 4 | 27 | 37 | 28 | 9 | 13 |
| ShardingSphere | 7 | 0 | 6 | 19 | 16 | 16 | 13 | 13 |

### Earlier builds

Alerts outside test code, and recall. A later build reports more calls, so its rows are not over the same alerts.

| Build | Projects | Checked | Correct | 95% interval | Calls | Found | Share found | Named | Share named |
| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 0.1.0-rc.2 | First six, first scan | 47 | 47 | 92.4% to 100% | 163 | 144 | 88.8% | 82 | 50.2% |
| 0.1.0-rc.3 | First six, seen during the fixes | 49 | 49 | 92.7% to 100% | 163 | 152 | 93.5% | 82 | 50.2% |
| 0.1.0-rc.3 | Held-back, first scan | 32 | 32 | 89.3% to 100% | 96 | 92 | 95.5% | 63 | 65.2% |

At 0.1.0-rc.3, the same five Jenkins calls counted as wrong leave 27 of 32, or 84.4% (68.2% to 93.1%). At 0.1.0-rc.5, the same six first projects, without CAS, have 155 of their 163 calls found (94.9%) and 93 named (57.3%).

### Agreement between the two labelers

| Build | Calls checked by both | Agreed |
| --- | ---: | ---: |
| 0.1.0-rc.2 | 29 | 29 |
| 0.1.0-rc.3 | 40 | 40 |
| 0.1.0-rc.5 | 47 | 47 |
| 0.2.0-rc.1 | 49 | 49 |
| 0.3.0-rc.1 | 64 | 64 |

They also listed the same 49 calls in the 46 files, across all 17 projects, that both read. Some calls are in more than one build's tenth, so the rows must not be added up. The second labels for 0.1.0-rc.5 were made twice, and the second set is the one counted: see [Changes after the first scan](#changes-after-the-first-scan).

### Where each figure comes from

[results.md](results.md) is what `score.py` prints for the labels in this folder and the scans of the six builds it names, unchanged. The tables above take from it the counts of calls checked and correct with their intervals, and the shares of recall with theirs. The script does not print the other figures. They are counted from the label files and the scans, over the rows whose `build` is `0.1.0-rc.5`, or the build a later section is about:

| Figure | How it is counted |
| --- | --- |
| Places in the code | The distinct paths and lines of a row's calls in `precision.tsv` |
| Defaults, and the marks that are off | Calls whose note in `precision.tsv` starts with `default`; the two with no mark also have the words `wrong mark`. A finding marked as a default that is none has a note that starts with `wrong mark`. The figures without the defaults use the same interval |
| Plain digests | `weak-now` calls whose note has the words `plain digest` |
| RSA, DSA and DH keys under 2048 bits | The five Jenkins calls named under the headline, and in test code `UsageStatisticsTest` line 113 and, at 0.3.0-rc.1, `TestSignatureScheme` line 95 in Tomcat, with two findings, and `RSATest` line 235 in Hutool. The figures that count them as wrong use the same interval |
| Calls found and named, and the causes | The `found`, `named` and `cause` columns of `recall.tsv`, over the rows of kind `call`, by the role of the project |
| Calls named only by a default | Rows of `recall.tsv` with `named` set to `yes` whose note has the word `default` |
| What is reported for a call found but not named | The components at the call's line in the project's CBOM |
| The six first projects without CAS | The script's weighted shares, with CAS left out |
| What 0.2.0-rc.1 changed | The SARIF results and the CBOM components of each project at 0.1.0-rc.5 and 0.2.0-rc.1, compared by path, line and symbol. A label counts as copied when its row at 0.2.0-rc.1 meets the rule for copying under [The projects](#the-projects), and a call as newly found when its row in `recall.tsv` has `found` set to `no` at 0.1.0-rc.5 and `yes` at 0.2.0-rc.1 |
| What 0.3.0-rc.1 changed | The rows of `changes.tsv` and the SARIF results. A label counts as copied by the same rule as at 0.2.0-rc.1, against the call's row at that build. Every call in the unseen projects was labeled anew. The marks and names of calls that do not alert are what `marks.py count` prints, added up over the projects. A call gains a name when its row in `recall.tsv` has `named` set to `no` at the earlier build and `yes` at 0.3.0-rc.1 |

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
| `reserve` | New. Kept back longest: scanned once the fixes are done, as a check on code that none of them was made for |
| `unseen` | New, chosen for 0.3.0 by [a rule of its own](#the-unseen-projects). Not scanned until 0.3.0-rc.1 is released, so no change in 0.3.0-rc.1 is made from its code. Seen since then |
| `unseen-0.4.0` | New, chosen for 0.4.0 by [carrying that rule on](#the-unseen-projects-of-040). Not scanned until 0.4.0-rc.1 is released |
| `unseen-reserve` | New, chosen with the `unseen` ones. Kept for one round, if the results of unseen projects lead to a fix: it is then scanned with the fixed build and with the last release before it. Those of 0.3.0-rc.1 led to none, so it is kept for 0.4.0 |

The headline is all new projects when the first results lead to no fixes. When they do, the headline is the held-back projects on the release with the fixes, with the earlier numbers beside it, and the first projects scanned again are marked as seen during the fixes. The reserve has a row of its own beside the headline.

"All new projects" means those with the role `first`, `held-back` or `reserve`. The unseen projects have rows of their own, beside the headline of 0.1.0-rc.5.

**A project scanned again with a later build** keeps its commit and the files drawn for recall:

- **The draw is made again** over the new scan. A call's key leaves out the build, so a call keeps its place in the order. A new call can push an earlier one out of a group that has a limit.
- **The draw also takes every finding that an earlier build lacks,** and every alert that it marks otherwise as a default, as the group `new`: see [Precision](#precision-1). It records each of them in `changes.tsv`, whatever group took it, with each named finding of the earlier build that the later one lacks, in test code too. For 0.3.0 and its release candidates the earlier build is 0.2.0-rc.1, the last one measured before it. For 0.4.0 and its release candidates it is 0.3.0-rc.1.
- **A first label is copied from the last build labeled only when nothing about the call changed:** its group, path, line, rule, symbol and algorithm, the SARIF results on its line, its mark as a default, and its occurrence in the CBOM, apart from rules that other calls add to a component it shares. Every other call is labeled anew.
- **The second labeler's tenth is drawn again** for the new build, so it can take calls whose first label was copied.
- **Each call listed for recall gets a row for the new build,** with `found`, `named` and `covered` set from the new scan and the new build's README.
- **The known projects are scanned again too.** Their row stays apart and is never the headline.

Each commit is the head of the project's default branch when the list was made, early on 11 Dec 2026 (UTC), or, for the known projects, the commit already in use. The unseen projects, those of 0.4.0 too, are at the head of their default branch on the day their list was made, 22 Dec 2026 (UTC).

### The unseen projects

**Why they are needed.** 0.3.0 reads more names, and its changes were picked from calls that 0.2.0-rc.1 could not name in the 14 projects. So figures from those projects flatter it. Projects never seen can show whether the new names are correct.

**How they are chosen.** This rule was written before the list was fetched and before any of their code was read:

1. **The list** is the 100 Java repositories with the most stars on GitHub, by GitHub's own search (`language:java`, sorted by stars), on the day the rule was written: early on 22 Dec 2026 (UTC).
2. **Left out,** going by the repository's page and the files at its top:
   - the 14 projects above, forks and archived repositories;
   - a repository with no Maven or Gradle build at the top: no `pom.xml`, `build.gradle`, `build.gradle.kts`, `settings.gradle` or `settings.gradle.kts`;
   - one that is no software project, such as a tutorial, a collection of examples or exercises, or a list of links.
3. **The rest are put in order by hash,** as calls are: the purpose is `unseen` and the key is the repository as `OWNER/NAME`.
4. **They are taken in that order.** Each is cloned, and its own directories for tests, examples, samples and benchmarks are listed from its file list, as for the 14.
5. **Its lines of code are counted** that match the text of a `likely` file, outside test code and hidden directories. Imports and comments do not count. `score.py likely` gives the number. That listing and that count are the only look at its code.
6. **The first four with 15 lines or more are pinned** in `projects.tsv`: three as `unseen` and the fourth as `unseen-reserve`. If the 100 run out first, the next 100 of the same day's list follow.

[unseen.tsv](unseen.tsv) holds the list, the reason for each one left out, and the count of each one taken. The first 14 in the order were taken, and the 14th was the fourth to pass. The same four pass when only the directories that every project shares are left out.

**How they are measured:**

- **Each is scanned twice on one day,** once 0.3.0-rc.1 is released: with it, and with the released 0.2.0. Neither scan is made earlier, so nothing in 0.3.0-rc.1 can come from them.
- **The sample is drawn from the scan of 0.3.0-rc.1.** The scan of 0.2.0 is its earlier build, so every finding 0.3.0 adds outside test code, for a call that selects an algorithm, gets a label.
- **Recall is given at both builds,** over the same files and calls, so the difference is the number of calls that gain a name. With three projects that number is rough.
- **If their results lead to a fix,** of any size, the three are marked as seen, and the fourth gets its one round: it is scanned on one day with the fixed build and with the released 0.2.0, and measured the same way.

### The unseen projects of 0.4.0

**Why new ones are needed.** 0.4.0 adds rules for calls that 0.3.0 does not find. Most were picked from the calls that 0.3.0-rc.1 missed in the 17 projects scanned so far, those with the role `unseen` among them. The others close limits that Shorline's README lists. So figures from any of the 17 flatter it.

**How they are chosen.** The rule above is carried on, over the same list and in the same order. This was written before any of these projects was cloned:

1. **The next in the order are taken,** from the 15th on, by steps 4 and 5: each is cloned at its commit in [unseen.tsv](unseen.tsv), its own test directories are listed, and its lines are counted.
2. **The first three with 15 lines or more are pinned** in `projects.tsv` as `unseen-0.4.0`.
3. **If fewer than three pass before the 100 run out,** those that passed are used. The next 100 of that day's list were not saved, so they cannot follow.

The 15th to the 25th in the order were taken, and the 25th was the third to pass. They are Telegram-Android, with 40 lines, Ghidra, with 19, and Sa-Token, with 16. The same three pass when only the directories that every project shares are left out, with 40, 19 and 17. Those counts were made first, so they were known when each project's own directories were listed, from their names alone.

`unseen-reserve` keeps its project, which has not been scanned.

**How they are measured:** as [the unseen projects](#the-unseen-projects) of 0.3.0 were, with 0.4.0-rc.1 in the place of 0.3.0-rc.1, and the released 0.3.0 in the place of 0.2.0.

- **Both scans of a project are made on one day,** once 0.4.0-rc.1 is released, and neither earlier.
- **Recall at both builds** gives the number of calls that 0.4.0-rc.1 finds and 0.3.0 does not. With three projects that number is rough.
- **A call that 0.4.0-rc.1 still misses is no reason for a fix.** It is counted, and a later version may add a rule for it.
- **If their results lead to a fix,** of any size, the three are marked as seen, and `unseen-reserve` gets its one round.

## What 0.3.0 has to meet

These conditions were written before any scan of 0.3.0, except for what the first one says of new TLS contexts and keys. That was added on 26 Dec 2026, before the release of 0.3.0-rc.1: see [Changes after the first scan](#changes-after-the-first-scan).

- **No new finding is wrong.** One that a labeler calls `wrong`, in any project, is fixed before 0.3.0 is released, or the change that gave it is taken out. The same goes for a mark as a default that is off, on a new finding or on one whose mark changed. `changes.tsv` names the new findings, and `results.md` counts those labeled `wrong`. The names of new TLS contexts that do not alert, and of new keys built from bytes, are checked in `marks.tsv` instead, where one that cannot be settled counts as wrong too. That file also has every call that does not alert and that is new, has another mark than before, or has a mark that cannot be told. `marks.py count` counts what is wrong there. A fix means a new release candidate, and new labels for what it changes.
- **The unseen projects meet the aim:** at least 90% of the alerts checked in their group `alert` are `correct`, pooled. That is the row of the unseen projects in the table of calls that alert, outside test code, in `results.md`; the groups `weak-now` and `new` stay out of it. With fewer than 20 alerts there, at most one may be wrong. Below that, the cause is fixed.
- **No call loses a name that 0.2.0-rc.1 gives it,** or that 0.2.0 gives it in an unseen project, with one exception: a name that 0.2.0 may read wrongly, in a class that inherits another declaration of it. The draw lists every named finding that the earlier scan has and the later one lacks, as `lost` in `changes.tsv`. That takes in test code, and every kind that gets its name through the same reading: a call that selects an algorithm, a TLS context and a key built from bytes. Each one is read. These are no loss:
  - the same algorithm under another name;
  - a name that gains its curve: `EC` that becomes `EC-secp256r1`, or `EC` that becomes `X25519`;
  - a name that becomes part of a fuller one on its line, as `SHA-256` in `PBKDF2-HMAC-SHA256`;
  - the `EC` finding of a spec whose curve is now read and joins a generator in the same method: the generator's line then has the finding, with its curve.

  Any other is a name that a call lost, and has to be the exception above.
- **A fix that comes from the unseen projects** sends the fixed build to the `unseen-reserve` project, for its one round. That project has to meet the first three conditions by itself, not pooled with the others. If it does not, the change in 0.3.0 at fault is taken out, since no unseen project is left to test another fix. If no change in 0.3.0 is at fault, the release waits.

## What 0.4.0 has to meet

These conditions were written before any rule of 0.4.0 was added and before any of its unseen projects was cloned, except for what the third one says of engines and modes. That was added once the projects were chosen, before any scan of them or look at their code. Most of these rules had been tried on the 17 projects by then, so most of what they add there was known.

- **No new finding is wrong,** in any project. This is the first condition of [0.3.0](#what-030-has-to-meet), with its rules for marks as a default, for `marks.tsv` and for a call that cannot be settled.
- **The unseen projects of 0.4.0 meet the aim:** at least 90% of the alerts checked in their group `alert` are `correct`, pooled. That is the row `unseen-0.4.0 projects` in the table of calls that alert, outside test code, in `results.md`. With fewer than 20 alerts there, at most one may be wrong. Below that, the cause is fixed.
- **No call loses a name that 0.3.0-rc.1 gives it,** or that 0.3.0 gives it in an unseen project of 0.4.0. There is no exception this time. What counts as no loss is what counted for 0.3.0, and two cases more:
  - a name that gains its parameter set: `ML-KEM` that becomes `ML-KEM-1024`, or `XDH` that becomes `X25519`;
  - the name of an engine that becomes part of the name of the mode it is built in, also where the two are on different lines: `DES` that becomes `DES-CFB`.
- **A fix that comes from the unseen projects of 0.4.0** sends the fixed build to the `unseen-reserve` project, for its one round. That project has to meet the first three conditions by itself, not pooled with the others. If it does not, the change in 0.4.0 at fault is taken out. If no change in 0.4.0 is at fault, the release waits.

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
| `new` | Every other finding outside test code that the scan of an earlier build lacks, and every other alert that it marks otherwise as a default. Drawn when the project has such a scan | All |

- A wrong `weak-now` call is a wrong high-severity alert, so every one is checked. Those that `alert` did not take get a table of their own and stay out of the numbers for `alert`.
- **The group `new` works the same way.** A release that reads more names adds findings, and where a group is full the draw would leave them out. A finding is the same in two scans when its path, line, symbol and algorithm are. An alert whose mark as a default changed is new too; for that, alerts are matched by path, line, rule and algorithm, which is how Shorline tells two alerts apart. The group takes calls that alert, calls rated `fine`, and calls with an algorithm that the policy does not rate, such as BLAKE2b. It takes no TLS context: one that asks for a retired version alerts as `weak-now`, so another group has it. The others are read with the marks, below.
- **The mark of a call that does not alert is checked apart.** An alert's text says when it is a default. The CBOM gives one mark for all calls of an algorithm, `default` only when every one of them is, so a scan of a project cannot show the mark of one call. For 0.3.0, `marks.py` therefore finds the mark that both builds give each call outside test code that is rated `fine` or not rated. That takes in TLS contexts, and keys built from bytes, which never alert, whatever their verdict:
  - It scans the project once for each file with such a call, with every other Java file excluded. Shorline lists nothing from an excluded file, but still reads the constants the call takes from it.
  - Where the file has several calls of one algorithm, it looks at each in a copy of the project's Java files in which the others have another name.
  - Where that cannot show the mark either, it is `unclear`. The file also declares the name as a constant, two such calls stand on one line and count as one, one of the others is not found in the text, or the scan does not give the call its name.

  Each call that is new, whose mark changed, or whose mark is `unclear` in either build is listed in `marks.tsv`. One labeler reads it in the code, by the rule on marks below, and writes the mark it should have, or `uncertain`. No second labeler checks these. The results say how many calls were read, how many marks are off, how many could not be told, and how many the labeler could not settle. The fourteen projects scanned before have 320 calls outside test code that do not alert, 75 of them keys, in a build of 0.3.0-rc.1 made before its release. The script told the mark of 319, each the same as the one Shorline's library gives the call, and one was `unclear`.
- **The names of new TLS contexts and keys are checked there too,** since the draw leaves them out. The labeler writes whether the name is `right`, `wrong` or `uncertain`, by the rules on labels and on several names below. No second labeler can settle an `uncertain` one, so it counts as wrong, as a call does that neither labeler can settle. The names of all other new calls are labeled in `precision.tsv`. For those that do not alert, `marks.py count` stops when `changes.tsv` does not list one as new.
- Calls that alert come from the SARIF file. The others, rated `fine` or not rated, come from the CBOM, from components whose confidence is `high` or `default`: a default names the algorithm the code passes unless it is given another. The CBOM also lists keys built from bytes, as components whose asset type is `related-crypto-material`; the draw leaves those out, since a key spec is counted apart, in `recall.tsv`. Only the list of lost findings and `marks.py` read them. And it lists name constants; `score.py` tells a call from a constant by its snippet: in a call, the symbol's last name is followed by `(`, such as `getInstance` for `Cipher.getInstance`, or `SHA256Digest` for `new SHA256Digest`, written with or without its package. It stops when an occurrence has no symbol or snippet, or when the snippet contradicts its component, such as a call in a component that holds only constants.
- **The draw is by hash,** so anyone can repeat it in any language. Items are sorted by the SHA-256, in hex, of the seed, a purpose and the item's key, joined by `|`, and the first are taken. The seed is in `score.py`.
  - A call's key is its project, path, line, SARIF rule (`fine` for a call rated `fine`, `unknown` for one not rated) and algorithm, joined by `|`, with `|2`, `|3` and so on added to repeats in the order of the SARIF file, or of the CBOM for calls that do not alert. Its purpose is `precision`. Its id is the first 12 hex digits of the SHA-256 of its build and key, joined by `|`.
  - A file's key is its path, and its purpose is `files|PROJECT|GROUP`.
  - The second labeler's tenth is drawn over the calls' ids with the purpose `check`, and over the files' paths with `check|PROJECT`. It takes a tenth, rounded up, of all the calls drawn for one project and build, whatever their group, and a tenth, rounded up, of the files drawn for the project.

**Labels.** Each call drawn gets one:

| Label | When |
| --- | --- |
| `correct` | All three hold: the line calls or builds the API the finding names, with the real class (`java.security`, `javax.crypto`, `javax.net.ssl` or `org.bouncycastle`, by its full name or by an import of the class, its package or its module); the algorithm or protocol is one the code can select there, read with the rules on several names below; and the verdict is the one Shorline's policy gives it as the code uses it, read with the rules on verdicts below |
| `wrong` | Anything else, with a reason: `class` (a class of the same name from another package), `algorithm`, `verdict`, `repeat` (an exact repeat of another finding) or `other` |
| `uncertain` | The labeler cannot settle it. The second labeler settles it, giving a reason if it is wrong; if neither can, it counts as wrong, with the reason `unsettled` |

- **One call may give several findings,** such as the agreement, KDF and cipher of one integrated-encryption engine. Each is judged alone; only an exact repeat is a double count.
- **Details** (key size, curve, mode, padding, digest, Argon2's type) are scored apart: `right`, `wrong` (any detail wrong) or `none` (none reported).
- **A protocol is judged by the version the code asks for,** not by what a JDK then runs: current JDKs turn retired versions off for a client, and do not limit a server by the name.
- **The policy is not on trial.** Precision covers finding the call and applying the policy as written. The labels give the algorithm of every call checked, for anyone who disputes the policy itself.

**Rules on several names.** One call can select one of several algorithms, and Shorline then gives a finding for each. It marks a finding as a default when code outside the file can set another name:

| Case | Label |
| --- | --- |
| The code can pass several names: a local set in several branches, the two sides of `?:`, or a method that returns one of several names | Each finding is judged alone. It is `correct` when some path through the file passes that name to that call. Which path runs in practice is not the question |
| A name that a caller in the same file passes as an argument, through any number of methods or a constructor | `correct` by the same test: some path through the file passes that name to that call |
| A name from a table, an enum or a constant, as in `NAMES[i]` or `suite.digest()` | `correct` when the code reads that table, enum or constant at the call and it holds the name. Which index, key or constant occurs at run time is not the question |
| No path passes the name to the call, such as one that is always replaced first, or one set just before a `return` or a `throw`. The same goes for a name the code rules out, such as that of `Suite.OLD` where the code can only use `Suite.NEW` | `wrong`, with the reason `algorithm` |
| A default: the name the code passes unless a caller, a setter or another file sets another | `correct` by the same test: some path through the file passes that name. The note has the word `default`, and says so when every caller in the project is seen to set another name |
| The mark itself is off: a default that nothing outside the file can change, or a finding with no mark where something can | The mark does not change the label. The note has the words `wrong mark`. A finding marked as a default that is none is not counted as a default, so its note starts with `wrong mark` |
| A name the code can pass and Shorline does not report | Nothing here: a missed name is a matter for recall |

- **The results count the defaults,** and also give precision without them. They rest on a weaker claim than the rest: the algorithm is the one used unless someone picks another.
- **The results also count the places.** A call with three names adds three findings to precision but one place in the code, so the number of places goes beside the number of findings.

**Three rules on verdicts.** The first two are needed since the same hash can be weak in one place and not in another. The third is for keys the policy rates by size:

| Case | Label |
| --- | --- |
| A broken hash that the code passes, as an object or a name, to a construction the policy rates as not weak when named, such as HMAC, a key-derivation function or PBKDF2 | `wrong`: Shorline contradicts its own policy, since `PBKDF2WithHmacSHA1` by name is not weak |
| A broken hash used as a plain digest, for any purpose, such as SHA-1 for a cache key; a hash the code feeds into a loop of its own counts as this, and so does one the code runs itself on a value it then gives to such a construction, such as a long password hashed before it becomes an HMAC key | `correct`, with a note. It is still SHA-1 in the inventory, and the notes show how many alerts a team would likely dismiss |
| A key the policy rates by its size, such as RSA, DSA or DH, whose size Shorline does not report | `correct` as `quantum-vulnerable`, with a note that gives the size where the code shows one. The policy rates a key `weak-now` only where Shorline can read its size, so this is the policy's verdict even when the key in use is under 2048 bits. The results also give precision with some of these calls counted as wrong: those where the Java source shows that the key is under 2048 bits, by a size it passes or a key written out in it. A key whose size the source does not show, one read from a file, or one that the other side of an exchange picks, is not one of them |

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
| Other BouncyCastle code that runs a named algorithm | Provider classes such as `new Keccak.Digest256()`, and static key derivation such as `SCrypt.generate(...)` |

Three rules on what one call is:

- **A class built inline as the argument of another counted class is part of that call.** `new HMac(new SHA512Digest())` is one call, HMAC with SHA-512, and `new PKCS5S2ParametersGenerator(new SHA256Digest())` is one call, PBKDF2 with HMAC-SHA256. It is named only if the whole algorithm is.
- **A spec given to a generator in the same method counts with the generator's call,** even on another line. A spec used any other way counts on its own.
- **A call that can select several algorithms is one call.** Its `algorithm` lists every name the file shows for it, joined by ` or `, with `or parameter` added when code outside the file can set another. `parameter` alone means the file shows none. A constant of another file or of a library counts as a name the file shows.

Counted apart, by kind, and not in recall:

| Kind | Why |
| --- | --- |
| `key-spec`: `SecretKeySpec` and other key and parameter specs | They label a key or carry parameters; the call that uses them selects the algorithm and is counted. Shorline lists a `SecretKeySpec` as a key in the CBOM, with no alert, and that list is not measured |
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
4. **Found:** Shorline reports something at that line. A key built from bytes is no call, so one reported at that line does not count. **Named:** it reports the right algorithm there. A wrong algorithm counts as found, not named. Argon2's type is a detail, like a key size or a curve: a call reported as Argon2 is named, whatever its type. `score.py score --scans` checks every `found` against the scan of its build. Where a call can select several algorithms:
   - It is named only when Shorline reports every name the file shows for it, and no wrong one. In a `switch` with cases for EC and DSA and RSA as the fallback, RSA alone is not enough. The note then has the word `partial`, and the cause is why the others were not read.
   - Names that only code outside the file can set do not count against it. So a call whose file shows one name, its default, is named when that default is reported. The note has the word `default`, and the results say how many calls are named only by a default.
5. **Covered:** each call is also marked as going through an API that the README of the build measured says Shorline reads, or not. Recall is given over all calls and over covered calls.
6. **Weights.** The groups are sampled at different rates, and calls in `other` files are mostly ones Shorline has no rule for, so mixing them unweighted would flatter recall. Each file stands for the files of its group that were not read: its weight is the group's size over the number read.
7. **Pooled recall** is the weighted calls found over the weighted calls, summed over the projects. A project with more calls counts for more. Its 95% interval comes from drawing the files again with replacement, inside each project and group, 2,000 times by hash.
8. **Each call not named gets a cause:** `other-file` (a constant in another file or library), `parameter` (a parameter or field), `config`, `no-rule`, `name-missing` (an algorithm or class name Shorline's tables lack), `wrong-name`, `wrapper` (the project's own method), `not-read` (a file Shorline skipped) or `bug`.

## The second labeler

- **Both labelers were automated.** The same tool did both passes, the second in a fresh session, and no person checked the labels. Two passes by one tool can share a mistake, so their agreement shows that the labels are consistent, not that they are right.
- A random tenth of each project's calls and files, drawn by hash, goes to a second labeler, who labels them without seeing the first labels.
- The second labeler also settles every call labeled `uncertain`. A settled call rests on one labeler's judgment, not two, so the results say how many there are.
- The results give the share of labels on which the two agree, over the blind tenth only. If, in any one build, they disagree on more than 5% of the calls labeled `correct`, or of those labeled `wrong`, the first labeler labels every call of that kind in that build again.
- Where a project is scanned again, agreement is given for each build. Pooling the builds can count one call twice, since a copied label can fall in the tenth of both. Calls listed in shared files are compared at the project's first build only.
- The kinds counted apart are a best-effort record, `other` most of all: the agreement on recall is over calls only, and the two labelers' lists of the rest are not compared.

## Reading the results

- Counts are always given. A percentage is given only for 20 calls or more.
- Pooled precision is over the calls drawn, with no weights: a project with 2,000 alerts adds its 50 drawn calls, as one with 50 alerts does. Pooled recall, by contrast, is weighted.
- Pooled precision has a 95% Wilson interval. It treats calls as independent; calls in one project repeat patterns, so the true uncertainty is wider.
- Recall covers the files the text searches match. Crypto reached only through a project's own wrapper classes in other files is outside it.
- Where a project passes algorithm names through fields or parameters, "found" is high and "named" much lower. Both are reported.
- Every result names the Shorline build and each project's commit.
- **The tables in [results.md](results.md) end with a receipt:** the SHA-256 of `score.py`, `projects.tsv`, each label file and, with `--scans`, each binary and scan in the folders given. The same files give the same tables, so anyone holding them can tell the tables are theirs. Text files are hashed with CRLF line ends read as LF, as git stores them. A scan run again with the same binary at the same commit gives the same SARIF file. The CBOM's hash leaves out its serial number and timestamp, which change on every scan, and is taken over its JSON with sorted keys and no spaces. `marks.tsv` is not in it, since `marks.py count` reads that file.

## Changes after the first scan

The first new projects were scanned on 12 Dec 2026. What changed in this method since:

| Date | Change | Why |
| --- | --- | --- |
| 13 Dec 2026 | The line that the kinds counted apart are a best-effort record | The two labelers' lists of uses that are not calls differed in length, and the method did not say how thorough that list should be |
| 14 Dec 2026 | The third rule on verdicts | Seven alerts in Jenkins, a held-back project, use RSA or DH keys whose size Shorline does not report. The first labeler marked them `uncertain`, and the second settled them as `correct` under the policy's wording. The rule was written after that and records that reading; it changed no label at that build |
| 14 Dec 2026 | The rules for a project scanned again, "the build measured" in step 5 of recall, and agreement for each build | The first results led to fixes, so nine projects were scanned again with the next build |
| 15 Dec 2026 | The rules on several names, for precision and for recall | Shorline now reports each name a call can pass, and defaults. The rules were written before any label at that build, but not before its output was seen: each new alert of this kind in the twelve projects scanned by then, four of them in Netty, a held-back project, had been read in the source and judged right before the change was released |
| 15 Dec 2026 | Keys built from bytes are left out, and `tls` is a kind of its own whose retired versions are checked for precision | Shorline now lists both |
| 15 Dec 2026 | CAS moves from `reserve` to `first` | Its first scan showed that Shorline did not read `import module java.base;`, which led to a fix. Before the fix, its alerts were counted, its code was searched for such imports and for `getInstance` calls, and short fragments of 17 files were read, but not the source behind any alert. The same fix came with a new grammar for Java, which changed no result in the other projects |
| 15 Dec 2026 | What a `reserve` is for | It was to be scanned only if the held-back projects fell short. Later fixes changed how every algorithm name is read, so Tomcat was scanned to check them on code they were not made for. Its alerts had been counted, and one of its calls that can pass several names had been read, before the rules on several names were written |
| 15 Dec 2026 | The headline stays with the held-back projects, scanned again | The fixes since their first scan were made for gaps found in other projects. They are no longer unseen, though: they were scanned with each fix in between. So the results say that this is the second time they are measured |
| 15 Dec 2026 | In Tomcat and CAS, 12 of the 38 files were read for recall after Shorline's output for their drawn calls had been seen, and five long files were read by crypto keywords and not line by line | The calls drawn for precision were labeled before the files were read. This departs from step 3 of recall. A text search of all 38 files for the forms of call that count found none missing from the list |
| 15 Dec 2026 | The second labels for 0.1.0-rc.5 were made twice, and the second set is the one kept | The first time, the notes the second labeler started from held the results of the earlier rounds: full agreement, and no alert labeled `wrong` outside test code in the new projects. That could have nudged the labels toward `correct`. The pass was made again in a session that started with no results and no labels, from blank sheets, these rules and the projects' source. Both sets agree with the first labels on every call |
| 15 Dec 2026 | The second rule on verdicts names a hash the code runs itself before a construction | Both second passes asked which rule covers SHA-1 that Elytron's `ScramDigestPasswordImpl` runs on a long password before using it as an HMAC key. Both labelers had read it as a plain digest, and the rule now says so; it changed no label |
| 15 Dec 2026 | The seven Jenkins calls settled by the second labeler are labeled `correct` at 0.1.0-rc.5, not copied as `uncertain` | Nothing about the calls changed, but the third rule on verdicts now covers them. None of them is in the second labeler's tenth for that build, so each still rests on one labeler's judgment, and the results count them that way |
| 15 Dec 2026 | The third rule on verdicts says which calls its second figure counts as wrong | It read as every key whose size Shorline does not report. The figure is there to show the keys that are weak in use. In the held-back projects at 0.1.0-rc.5, this reading gives 31 of 36. Counting every RSA, DSA or DH key with no size as wrong gives 24 of 36, with signatures left out. A key read from a file is left out so that the figure can be checked from the source file alone: two test alerts in CXF decode 1024-bit keys kept in files of the project, and do not count |
| 15 Dec 2026 | The statement that both labelers were automated | This page said "by hand", which reads as the work of people |
| 15 Dec 2026 | The 5% of disagreement that asks for new labels is taken in each build | The rule did not say, and the script took it over all builds together, where one build's disagreement could be lost. The two labelers had not disagreed on any label, so nothing was labeled again |
| 20 Dec 2026 | For 0.2.0, the headline stays that of 0.1.0-rc.5, and the figures of 0.2.0-rc.1 stand beside it, marked as seen | Every project has now been seen. Some changes in 0.2.0 were written from calls that 0.1.0-rc.5 missed in the new projects, three of them in NiFi, a held-back project. So no figure of 0.2.0 is one of unseen code. This was decided on 18 Dec 2026, before any change in 0.2.0 was made |
| 20 Dec 2026 | A finding marked as a default that is none is not counted as a default. The WildFly Elytron finding at `PasswordBasedEncryptionUtil` line 538 is labeled so at 0.1.0-rc.5 and 0.2.0-rc.1, and three RSA calls in Jenkins, Netty and Spring Security get notes with the key size the code shows, at every build that lists them | The second labeler, at 0.2.0-rc.1, read that mark as off, where the first labels had counted the finding as a default. It also gave key sizes that the third rule on verdicts asks for and the first labels left out. No label changed. The defaults at 0.1.0-rc.5 fall from 11 to 10 in the new projects, and none of the keys is under 2048 bits |
| 20 Dec 2026 | Argon2's type is a detail: a call reported as Argon2 is named, whatever its type, and for precision the type is one of the details | Shorline 0.2.0-rc.1 reports Argon2 without its type, and the method did not say whether the type is part of the algorithm. The policy rates every type `fine`. The reading was chosen after the output of 0.2.0-rc.1 was seen, and it decides four of the seven calls newly named in the new projects |
| 22 Dec 2026 | The roles `unseen` and `unseen-reserve`, the rule that chooses their projects, and the conditions 0.3.0 has to meet | The changes in 0.3.0 were picked from calls in the 14 projects, so those cannot show how it does on other code. All of this was written before any change in 0.3.0 was made |
| 22 Dec 2026 | The group `new`, and `changes.tsv` | 0.3.0 will add findings, many of them rated `fine` in projects where the draw of `fine` calls is already full. Without the group most of those would get no label. The file records which findings are new, whatever group took them, and which ones the later build lost, so the conditions can be checked from the files |
| 22 Dec 2026 | The rules on names that a caller passes, and on names from a table, an enum or a constant | 0.3.0 will report such names, and the rules did not name the cases. Written before any scan of it |
| 22 Dec 2026 | For recall, a constant of another file or of a library counts as a name the file shows, and the label of one call in WildFly Elytron is corrected to match, at all four builds | The labels already treated ten of the eleven such calls so. The eleventh, `DigestAuthenticationMechanism` line 202, falls back to `MD5`, a constant of another file, and was labeled `parameter`. It is now `MD5 or parameter`, with the cause `other-file`. The call is found and not named either way, so no share changes. One call moves between two causes: in the first projects at 0.1.0-rc.5, `parameter` falls from 59 to 58 and `other-file` rises from 8 to 9 |
| 23 Dec 2026 | The unseen projects stay unseen after one text search of their files | While a change in 0.3.0 was reviewed, a search for Lombok's `@Builder` ran over the folder that holds them. It printed ten file paths of ShardingSphere's SQL parser and nothing of the other three. No scan was made and no code changed afterwards: only a limit in the README, from a test made before the search. How Shorline treats builders stays as it is until these projects are measured |
| 26 Dec 2026 | `marks.py` finds the marks of calls that do not alert. The files a call's names come from are no longer looked up by hand | The first plan was to scan each file alone, then again with the files a labeler found. A scan of the project with the other files excluded reads their constants without that. This was written before the release of 0.3.0-rc.1 and before any scan of an unseen project, and tried on projects already scanned |
| 26 Dec 2026 | The names of new keys, and of new TLS contexts that do not alert, are checked in `marks.tsv` | No new finding may be wrong, but the draw leaves these out, so no labeler would have read them. One that cannot be settled counts as wrong, as in `precision.tsv`. In the projects already scanned, a build made before the release of 0.3.0-rc.1 gives 22 of them among 86 new findings outside test code. That count was seen before this was written. No unseen project had been scanned |
| 27 Dec 2026 | In the unseen projects, 31 of the 76 files, which hold 73 of the 97 calls, were listed for recall after Shorline's output for their drawn calls had been seen, and 42 were read in full only after its output for all their calls had been seen | The calls drawn for precision were labeled before the files were read, and 42 files were at first read only in part, or searched for crypto keywords. This departs from step 3 of recall. The list of calls was finished before the rest of the output was opened, and reading the 42 files in full added no call to it |
| 27 Dec 2026 | The notes of 30 calls get the key size that the code shows, and two notes on plain digests are corrected, at every build that lists them | The third rule on verdicts asks for these sizes. The second labeler's notes at 0.3.0-rc.1 gave some that the first labels left out, and a search of the file behind every RSA, DSA and DH call without a size found the rest. The other two notes are on PDFBox: `CertInformationHelper` line 55 hashes a signature, not a certificate, and `OcspHelper` line 640 hashes the issuer's name as well as its key. No label changed, and none of the 30 calls is shown to use a key under 2048 bits, so no figure moves |
| 28 Dec 2026 | The role `unseen-0.4.0`, the rule that chooses its projects, and the conditions 0.4.0 has to meet | Most rules that 0.4.0 adds were picked from calls missed in the 17 projects, so those cannot show how it does on other code. All of this was written before any of these rules was added. Most of them had been tried on the 17 projects, and none on any other |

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

   A project already drawn for another build, or an unseen one, also needs `--earlier` with the folder of the earlier build's scans, which must be an older build. Such a draw also adds its rows to `changes.tsv`. The labels up to 0.2.0-rc.1 were drawn before this option, so they hold no `new` rows, and `changes.tsv` has rows only from 0.3.0-rc.1 on. To draw one of those builds again, start with an empty folder for `--labels`.

4. Label `precision.tsv`. Read each file in `files.tsv`, list its calls and other uses in `recall.tsv`, and write its number of calls in `calls`, 0 for none. A file whose `calls` is empty counts as not read.
5. Add the calls labeled `uncertain` to the second labeler's file, who then fills in the three `second-*.tsv` files:

   ```sh
   python3 accuracy/score.py uncertain
   ```

6. Check the labels and print the tables, with `--scans` once for each build's folder:

   ```sh
   python3 accuracy/score.py score --scans ../accuracy-run/scans-0.1.0-rc.2
   ```

7. For a release with an earlier one to compare, find the marks of the calls that do not alert, for each project. Give each build's binary with the folder of its scans:

   ```sh
   python3 accuracy/marks.py list keycloak --binary path/to/shorline --scans ../accuracy-run/scans-0.3.0-rc.1 --earlier-binary path/to/earlier/shorline --earlier ../accuracy-run/scans-0.2.0-rc.1 --clones ../accuracy-run/clones
   ```

   Read each call it adds to `marks.tsv` and write `default`, `plain` or `uncertain` in `should`. Where `name` is empty, write `right`, `wrong` or `uncertain` there. Then count what is wrong. This reads `changes.tsv` too, so draw the project with `--earlier` first, as in step 3:

   ```sh
   python3 accuracy/marks.py count
   ```

[results.md](results.md) is the output of step 6 for the labels in this folder, with the scans of 0.1.0-rc.2, 0.1.0-rc.3, 0.1.0-rc.5, 0.2.0-rc.1, 0.2.0 and 0.3.0-rc.1, in that order. `test_score.py` fails when it no longer gives the hashes of the script, the projects and the label files, so it is made again after any change to them.

The binaries named in it are the Windows releases. A binary for another system has another SHA-256 and should give the same scans: the Linux binary of 0.1.0-rc.5 gave the same SARIF and CBOM hashes for the three projects scanned with it, MINA SSHD, PDFBox and WildFly Elytron.

The scripts need bash, git and Python 3.10 or later, with no packages. `python3 accuracy/test_score.py` runs the tests of `score.py`, and `python3 accuracy/test_marks.py` those of `marks.py`. With the path of a Shorline binary in the variable `SHORLINE`, the second also runs that binary.

## Label files

All are tab-separated, with a header line, in `labels/`. An empty field keeps its tab, at the end of a row too, so an editor must not strip trailing whitespace from these files.

| File | One row for | Columns |
| --- | --- | --- |
| `precision.tsv` | Each call drawn | `id`, `project`, `build`, `group`, `path`, `line`, `rule`, `symbol`, `algorithm`, `sarif_rule` (or `fine`, or `unknown` for a call not rated), `label`, `reason`, `details`, `note` |
| `files.tsv` | Each file drawn | `project`, `group`, `candidates` (the group's size), `path`, `calls` (the number of `call` rows for the file in `recall.tsv`, the same for every build) |
| `recall.tsv` | Each call or use the first labeler lists | `project`, `build`, `path`, `line`, `kind` (`call` or a kind counted apart), `api`, `algorithm`, `covered`, `found`, `named`, `cause`, `note` |
| `second-precision.tsv` | Each call the second labeler checks | `id`, `project`, `build`, `path`, `line`, `rule`, `symbol`, `algorithm`, `sarif_rule`, `label`, `reason`, `note` |
| `second-files.tsv` | Each file the second labeler reads | `project`, `path`, `calls` |
| `second-recall.tsv` | Each call or use the second labeler lists | `project`, `path`, `line`, `kind`, `api`, `algorithm` |
| `changes.tsv` | Each draw given an earlier build's scans, and each finding that differs between the two | `project`, `build`, `earlier` (the earlier build), `change`, `id` (the finding's row in `precision.tsv`; empty for `compared` and `lost`), `path`, `line`, `symbol`, `algorithm`, `sarif_rule` |
| `marks.tsv` | Each project that `marks.py` compared, and each call to be read | `project`, `build`, `earlier`, `change` (`compared`, `new`, `mark` or `unclear`), `path`, `line`, `symbol`, `algorithm`, `sarif_rule`, `mark` (`default`, `plain` or `unclear`), `before` (the mark the earlier build gives; empty for a new call), `should` (the mark the code calls for, or `uncertain`), `name` (`right`, `wrong` or `uncertain`; `-` for a call that is not new or that `precision.tsv` has), `note` |

In `changes.tsv`, `change` is `compared` for the draw itself, `new` for a finding the earlier scan lacks, `mark` for an alert it marks otherwise as a default, and `lost` for a named finding the later scan lacks. The `new` and `mark` rows are outside test code. A `lost` row can be in test code and of any kind, and its `sarif_rule` holds the verdict the earlier scan gave. A call that the later scan names otherwise is one `lost` and one `new`. A draw that finds no difference still leaves its `compared` row.

`draw` fills in everything but the labels. The files depend only on the commit, so a project scanned again with a later build keeps its files, and its calls get rows in `recall.tsv` for that build.

[unseen.tsv](unseen.tsv) lies beside this page and is no label file. Its columns are `rank` (by stars), `repository`, `stars`, `left_out` (the reason, or `-`), `commit` (the head of the default branch that day) and `lines` (the count of step 5, or `-` for one that was not reached or was left out).
