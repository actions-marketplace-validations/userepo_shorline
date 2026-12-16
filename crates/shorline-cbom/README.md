# shorline-cbom

The CBOM writer of Shorline. It turns findings into a CycloneDX 1.6 cryptography bill of materials in JSON, and checks
the document against the specification before writing it.

[Shorline](https://github.com/userepo/shorline) is a command-line scanner that finds quantum-vulnerable
cryptography in Java code. To scan a project, use the [`shorline`](https://crates.io/crates/shorline) crate or the
GitHub Action.

The API is not stable: any 0.x release can change it, so pin an exact version.

Licensed under Apache-2.0.
