# Changes

<!-- One section per version, newest first, under a heading of the form
"## 0.1.2". The release workflow copies the section of the version it
releases into the release notes, and CI fails when the workspace's stable
version has none. Changes not released yet go under "## Unreleased", which
the pull request of the next release renames to its version. A release
candidate, such as 0.2.0-rc.1, uses the section of the version it leads to
unless it has one of its own. Once a candidate is out, changes for its
version go into that version's section. Write each paragraph and list item
on one line: a release page breaks lines where the text does. A section
ends at the next "## " heading outside a code block fenced with ``` or ~~~,
so show examples in such a block, not in <pre>. A comment like this one,
opened at the start of a line, is not copied, and a section with nothing
else counts as missing. In the section of the version checked, text after a
comment, on the line that closes it, fails: put it on a line of its own.
-->

## Unreleased

- **Deeply nested code:** a Java file with hundreds of blocks nested in one another, each reading a name, could hold up a scan for many seconds. A file with 400 such blocks is now read in under a second, with the same results.

## 0.3.0

- **Constants of other files:** a call given a constant that another scanned file declares, such as `Signature.getInstance(Algorithms.SEAL)`, was `unknown`. Shorline now reads the constant: a `static final String`, or a field of an interface, named with its class, through a static import, or inherited. The same goes for TLS versions, and for the names of keys and curves. A file that `--exclude` leaves out still gives its constants.
- **Callers in the same file:** a call given a parameter, such as `MessageDigest.getInstance(name)` in a method `hash(String name)`, was `unknown`. Shorline now reads the names that the file's own calls of `hash` pass. The same goes for constructors, for the constants of an enum, and for a field that a constructor or a setter fills. In a `private` method or constructor, or an enum's constructor, whose every use can be read, these are plain findings. In any other, code elsewhere can pass another name, so each is a default.
- **Enums of the same file:** a call given a name through an enum, such as `MessageDigest.getInstance(suite.digest())`, was `unknown`. Shorline now reads a field or a method of an enum that the file declares, and `name()`, for each constant the variable can hold. That is every constant for a parameter or a field that other code can set, or for what a method returns, and otherwise only those the file gives it, as with `Suite.NEW.digest()`. An enum with a constant that has a body of its own gives only `name()`.
- **Tables in the same file:** a call given a name from an array, a list, a set or a map, as in `for (String name : List.of("RSA", "EC"))` or `ALGORITHMS.get(id)`, was `unknown`. Shorline now reads every name in a table that the file writes out. A lookup whose index or key the code fixes, such as `NAMES[0]`, stays `unknown`. The names are defaults where other code can change the table.
- **Methods that return a name:** a `static`, `private` or `final` method of the file that returns its parameter now gives the name that the call passes, as in `MessageDigest.getInstance(orDefault("MD5"))`. A method of a class that extends another does not: the call stays `unknown`.
- **Gates and baselines:** a call that now has a name that alerts can fail a build with `--fail-on` that passed before, also when the name is a default. To a baseline from 0.2 it is a new use. Look at what the gate reports, then write the baseline again.
- **Wrong names in nested classes:** in a class nested in another, a name could mean a constant, or a class, that the inner class inherits. Shorline read the one the outer class declares, which could be the wrong algorithm. Where the two differ, the algorithm is now `unknown`.
- **Library:** `Scan` has two new fields, `declarations` and `sought`. Collect the first in a `DeclarationIndex` and pass it to `Analyzer::rescan` to read the constants of other files. `Analyzer::declarations` reads those of a file that is not scanned.

## 0.2.0

- **Key derivation:** a key-derivation function is now a finding of its own, with its hash: `HKDF-SHA256`, `PBKDF2-HMAC-SHA1`. Shorline finds the JDK's `KDF`, and BouncyCastle's classes for HKDF, KDF1, KDF2, the concatenation KDF, the key-wrapping keys of CMS, PBKDF1, PBKDF2, PKCS #12 and OpenSSL's derivation.
- **SHA-1 and MD5 in key derivation:** SHA-1 written inside such a class was a `weak-now` alert, though collisions do not break it there. It no longer alerts, and neither does MD5, except in PBKDF1 and in the derivations of PKCS #12 and OpenSSL. The same goes for BouncyCastle's `MGF1BytesGenerator` and `HMacDSAKCalculator`.
- **New alert:** `new OpenSSLPBEParametersGenerator()` runs over MD5, and is `weak-now`.
- **Key-derivation names:** names such as `PBKDF2WithHmacSHA256`, `HKDF-SHA256`, `PBKDF2`, `SCRYPT` and `ARGON2`, given to a `SecretKeyFactory`, were `unknown` and are now `fine`. A constant that holds such a name with its hash, such as `PBKDF2WithHmacSHA1`, is now listed as a name constant.
- **Password hashing:** Argon2, scrypt and bcrypt through BouncyCastle's classes are found, and are `fine`.
- **`DigestFactory`:** a digest from BouncyCastle's factory, such as `DigestFactory.createSHA1()`, is read as `new SHA1Digest()` is. MD5 and SHA-1 made that way alert, alone or in a signature.
- **SM2 encryption:** `new SM2Engine(...)` is listed with SM3, its default, only where it is clear that the code gives it no digest. A digest from a method, a `var` or another class was listed as SM3 too. It is now read, as from `DigestFactory.createSHA256()`, or the use is listed without a hash. So is one given a mode that Shorline cannot tell from a digest, such as a `var`, though SM3 runs there.
- **Ciphers with a 64-bit block:** Blowfish, CAST5, IDEA, Skipjack, TEA, XTEA and RC5 are now `weak-now`, by name and through BouncyCastle's engines, alone or in a mode or CMAC. By name they were `unknown`, and an engine built alone was not found. They share the SARIF rule `weak-now/64-bit-block`. RC5-64, whose blocks have 128 bits, stays `unknown`.
- **More BouncyCastle classes:** Shorline now finds `RC2Engine`, which is `weak-now`, the RSA signers `X931Signer`, `ISO9796d2Signer` and `ISO9796d2PSSSigner`, the EdDSA signers `Ed25519phSigner`, `Ed25519ctxSigner` and `Ed448phSigner`, the static methods of the low-level `Ed25519` and `Ed448` that sign, verify and make keys, and `HashMLDSASigner` and `HashSLHDSASigner`. It also finds the digests `SHA224Digest`, `SHA384Digest` and `SHA512tDigest`, which are `fine` unless a SHA-512 is cut to fewer than 224 bits, and `Blake2bDigest` and `Blake2sDigest`, which are `unknown`.
- **Two ways of using RSA that NIST no longer approves:** X9.31 signatures, by name and through `X931Signer`, and encryption with PKCS #1 v1.5 padding, such as `RSA/ECB/PKCS1Padding`, had RSA's transition dates, which NIST does not give them. FIPS 186-5 removed the first, and SP 800-131A disallows the second for key transport. The CBOM and the SARIF help now say so. Each has a SARIF rule of its own, `quantum-vulnerable/rsa-x931` and `quantum-vulnerable/rsa-pkcs1`, so on GitHub their alerts under `quantum-vulnerable/rsa` close and open again there. Verdicts do not change. Names do in two cases, which a baseline from 0.1 reports as new once with `--fail-on quantum-vulnerable`. `X931Signer` was listed as an RSA engine and a hash, and is now a signature, as the Baselines point says. A name of two parts, such as `RSA/PKCS1Padding`, which Java rejects, is now read as RSA with that padding: `RSA-PKCS1` instead of `RSA-PKCS1PADDING`.
- **X25519 and X448:** they were listed as ECDH, with the transition dates of ECDH, though NIST does not approve them. They are now listed as `X25519` and `X448`, or as `XDH` where Shorline cannot tell which, and the CBOM and the SARIF help say that they have no date. So is a curve spec that names one, by its name or its OID, such as `new ECGenParameterSpec("X25519")`, which was listed as `EC-X25519` where it was not given to a generator in the same method, and an XDH generator given the size that picks one, such as `initialize(255)`, which was listed as `ECDH-255`. They are still `quantum-vulnerable`, and nothing breaks them today. The SARIF rule is the new `quantum-vulnerable/xdh`, so on GitHub their alerts under `quantum-vulnerable/ecdh` close and open again there. A baseline from 0.1 reports each as new once with `--fail-on quantum-vulnerable`, and one with a KDF over MD2 or MD4 with `--fail-on weak-now` too.
- **Ed25519 and Ed448 curve specs:** `new ECGenParameterSpec("Ed25519")` was listed as an EC key, apart from the EdDSA generator it was given to, so one key gave two alerts. It is now EdDSA, as `EdDSA-Ed25519`, and folds into that generator. The verdict and the dates do not change. On GitHub, the alert of a spec given to no generator closes under `quantum-vulnerable/ec` and opens again under `quantum-vulnerable/eddsa`. A baseline from 0.1 reports such a spec, or the `EdDSA` generator it folds into, as new once with `--fail-on quantum-vulnerable`.
- **Low-level X25519 and X448:** Shorline now finds the static methods of BouncyCastle's `X25519` and `X448` classes that agree on a secret or make a key.
- **Baselines:** a use that still alerts inside a key-derivation class, `MGF1BytesGenerator` or `HMacDSAKCalculator` has a new name: PBKDF1, PKCS #12 and OpenSSL's derivation over MD5 or SHA-1, and any of these classes over MD2 or MD4. So does one of the new RSA signers over MD5 or SHA-1, which was listed as that hash and is now a signature such as `SHA1withRSA-ISO9796-2`. A baseline from 0.1 reports each as new once, as it does the new alerts. With `--fail-on quantum-vulnerable`, so are three kinds of use that alerted before: a signer given a digest from `DigestFactory`, or a `SHA224Digest`, `SHA384Digest` or `SHA512tDigest`, which gains its hash, as from `RSA` to `SHA256withRSA` or from `ECDSA` to `SHA384withECDSA`; an RSA engine given to one of the new RSA signers, which is now listed as that signer; and an `SM2Engine` whose hash changes as above. Write the baseline again after you have looked at what it reports.
- **Verdicts in a baseline:** with `--baseline`, the gate now reports a use as new when the baseline lists it with a milder verdict than it has now. It passed such a use before, and did not say that a newer Shorline rates it worse. The message says so, as in `1 use where the baseline has 1 with a milder verdict`.
- **Name constants:** a constant that holds a path or a label starting with a hash's name, such as `"md5/files"`, was listed as that hash. So was one starting with a cipher's name, such as `"aes/keys"`. A slash now counts only in a full transformation: the name of something that encrypts, a mode and a padding, of which Shorline knows at least one, as in `AES/GCM/NoPadding`. A constant with two of the three parts, such as `"AES/GCM"`, is no longer listed, since Java takes none.
- **SHA-1 note:** an algorithm that uses SHA-1 and is `fine`, such as `HmacSHA1` or PBKDF2 over SHA-1, now carries what NIST says: it retires SHA-1 by the end of 2030. The CBOM has it in the new property `shorline:nist-note`, and a line under the table counts the ones calls use. No verdict, alert or gate changes.
- **Library:** `shorline-core` adds a family to `Algorithm` for each kind of key derivation, for MGF1, for X25519 and X448 (`Algorithm::Xdh`) and for each of the seven ciphers with a 64-bit block, and `Primitive::Kdf`, `Primitive::Other`, `Function::KeyDerive`, `Padding::X931` and `Policy::nist_note`.
- **Library, changed without a compiler error:** `Concern::QuantumVulnerable` no longer covers X9.31 signatures and RSA encryption with PKCS #1 v1.5 padding. They give the new `Concern::QuantumVulnerableVariant`, which holds a `Variant`. X9.31 was `Padding::Other("X9.31")` and is now `Padding::X931`. `Algorithm::Ecdh` no longer covers X25519 and X448.

## 0.1.1

Shorline now gives what NIST says about ending the use of quantum-vulnerable algorithms: the final NIST IR 8547, published in October 2026, and FIPS 186-5 for DSA. It reports the same findings as 0.1.0.

- **Transition dates:** the SARIF help followed the 2024 draft of IR 8547, which deprecated only the algorithms with 112 bits of security after 2030. It now follows the final report, which deprecates all the quantum-vulnerable algorithms NIST approves after 2030 and disallows them after 2035.
- **DSA:** the help and the CBOM now say that NIST no longer approves DSA for new signatures. Since 2023, FIPS 186-5 keeps it only to verify existing ones.
- **ElGamal, DHIES, ECIES, ECNR and SM2:** they had dates NIST never gave them. IR 8547 lists every quantum-vulnerable algorithm NIST approves, and these are not among them, so the help and the CBOM now say so.
- **Short keys:** the advice now says that for DSA, DHIES and ElGamal a longer key is not enough, since NIST does not approve them for new use.
- **Library:** `shorline-core` adds `Concern::nist_transition` and deprecates `Verdict::deadline`.

## 0.1.0

First release.
