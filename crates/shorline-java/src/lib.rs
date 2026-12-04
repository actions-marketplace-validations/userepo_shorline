//! The Java analyzer for Shorline.
//!
//! An [`Analyzer`] parses a Java source file and reports each call that
//! selects a cryptographic algorithm as a `shorline_core::Finding`.
//!
//! What it recognizes is data, not code: a table of rules, each naming a
//! static method and which of its arguments holds the algorithm name, and
//! a table of the names Java code writes. Both ship inside the crate.
//!
//! The rules cover the factory methods of the Java Cryptography
//! Architecture: `Cipher`, `Signature`, `KeyPairGenerator`, `KeyAgreement`,
//! `KeyFactory`, `MessageDigest`, `Mac` and `KeyGenerator`.
//!
//! # Limits
//!
//! - The algorithm is read only from a string literal passed straight to
//!   the call. Any other argument gives a finding with no algorithm.
//! - Key sizes and curves set by later calls are not read.
//! - A class is recognized by its imports within one file. A class in the
//!   same package as the file, used without an import, is not.
//! - Two kinds of type declared in another file can hide an imported
//!   class of the same name: a member type that a class inherits, and a
//!   class in the file's own package, which hides an on-demand import.
//!   Neither is seen.

mod analyzer;
mod names;
mod rules;

#[doc(inline)]
pub use analyzer::{Analyzer, Scan, ScanError};
#[doc(inline)]
pub use rules::RuleError;

/// The rules that ship with Shorline.
const RULES: &str = include_str!("../rules/jca.toml");

/// The algorithm names that ship with Shorline.
const NAMES: &str = include_str!("../rules/names.toml");
