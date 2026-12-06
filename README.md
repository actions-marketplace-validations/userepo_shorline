# Shorline

Fast scanner that finds quantum-vulnerable cryptography in code and dependencies and outputs a CycloneDX CBOM. No server required.

Status: early development

## What works today

- `shorline scan` walks a directory, skipping hidden files and what `.gitignore` excludes, and writes a CycloneDX 1.6 CBOM in JSON.
- In Java source, it finds the calls that pick an algorithm by name: `Cipher`, `Signature`, `KeyPairGenerator`, `KeyAgreement`, `KeyFactory`, `MessageDigest`, `Mac` and `KeyGenerator`, and curves chosen with `new ECGenParameterSpec(...)`.
- It finds BouncyCastle's own classes: engines, modes, paddings, signers, key agreement, ML-KEM, key pair generators, MACs, digests and named curves. An engine, signer, digest or MAC built inline as an argument of the class that uses it counts as one use: `new GCMBlockCipher(new AESEngine())` is AES in GCM.
- It reads a name written as a literal, as a constant declared in the same file, or as a local variable set once.
- It reads the key size or curve a generator is given, such as `initialize(2048)`.
- It reports string constants that name an algorithm, even when no call it sees uses them.
- Each algorithm becomes one CBOM component, with a verdict and every place it was seen.

Not yet:

- Names held in a constant declared in another file. The call is still reported, with the algorithm as `unknown`.
- A BouncyCastle mode, padding, `CMac`, `GMac` or `DSADigestSigner` given an engine or signer built elsewhere: the engine is reported where it is built, without the class that uses it.
- BouncyCastle engines other than RSA, ElGamal, AES, DES, Triple DES, RC4 and ChaCha20. A mode, padding or MAC given one inline is reported with the algorithm as `unknown`. Given one built elsewhere, nothing is reported.
- The curve of a BouncyCastle EC key: the curve lookup is reported on its own, and the key pair generator as EC with no curve.
- Libraries declared in build files.

## Build

Shorline needs Rust 1.100 or later and a C compiler, which builds the Java grammar.

```sh
cargo build --release
```

The binary is `target/release/shorline` (`shorline.exe` on Windows).

## Usage

Scan the current directory and print the CBOM:

```sh
shorline scan
```

Scan another directory and write the CBOM to a file:

```sh
shorline scan path/to/project --output cbom.cdx.json
```

A summary goes to standard error:

```text
files scanned: 42, skipped: 0, findings: 7
```

`skipped` counts files and directories Shorline could not read. They do not fail the scan.

Files are scanned in parallel, one thread per logical CPU. To use fewer, set `RAYON_NUM_THREADS`, such as `RAYON_NUM_THREADS=4`. The output is the same on any number of threads.

## Reading the CBOM

Each algorithm is a component of type `cryptographic-asset`. Its `evidence` lists the file, line, symbol and source text of every place it was seen. The symbol is the API a call went through, or the constant's name. Its `properties` carry what Shorline concluded:

| Property | Meaning |
| --- | --- |
| `shorline:verdict` | `fine`, `quantum-vulnerable`, `weak-now` or `unknown` |
| `shorline:nist-transition` | NIST's transition dates, on quantum-vulnerable assets |
| `shorline:confidence` | `high` when a call names the algorithm, `medium` when it does not, `low` when only a constant was seen; the highest across every place |
| `shorline:rule` | the rule that matched, once per rule |

`weak-now` means broken or too weak today, quantum computers aside: MD5, SHA-1, DES, 3DES, RC2, RC4, and signatures or password-based keys built on MD5 or SHA-1. HMAC over MD5 or SHA-1 is not weak, since collisions do not break it. Nor is PBKDF2, which uses HMAC.

## License

Apache-2.0. See [LICENSE](LICENSE).
