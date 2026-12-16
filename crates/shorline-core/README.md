# shorline-core

The parts Shorline's analyzers and writers share: the findings, the policy that gives each one a verdict, and the
walker that lists a project's files.

[Shorline](https://github.com/userepo/shorline) is a command-line scanner that finds quantum-vulnerable
cryptography in Java code. To scan a project, use the [`shorline`](https://crates.io/crates/shorline) crate or the
GitHub Action.

The API is not stable: any 0.x release can change it, so pin an exact version.

Licensed under Apache-2.0.
