# Shorline

Fast scanner that finds quantum-vulnerable cryptography in code and dependencies and outputs a CycloneDX CBOM. No server required.

Status: early development

## What works today

- `shorline scan` walks a directory, skipping hidden files and what `.gitignore` excludes, and writes a CycloneDX 1.6 CBOM in JSON.
- The detection rules are not in yet, so the CBOM lists no cryptographic assets.

## Build

Shorline needs Rust 1.100 or later.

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
files scanned: 42, findings: 0
```

## License

Apache-2.0. See [LICENSE](LICENSE).
