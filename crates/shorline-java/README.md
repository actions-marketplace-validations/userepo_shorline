# shorline-java

The Java analyzer of Shorline. It finds the calls in Java source that select a cryptographic algorithm, and the crypto
libraries that Maven and Gradle build files declare.

[Shorline](https://github.com/userepo/shorline) is a command-line scanner that finds quantum-vulnerable
cryptography in Java code. To scan a project, use the [`shorline`](https://crates.io/crates/shorline) crate or the
GitHub Action.

The API is not stable: any 0.x release can change it, so pin an exact version.

Licensed under Apache-2.0.
