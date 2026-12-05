//! The Java analyzer for Shorline.
//!
//! An [`Analyzer`] parses a Java source file and reports each call or
//! constructor that selects a cryptographic algorithm as a
//! `shorline_core::Finding`. It also reports, at low confidence, each
//! string constant that names an algorithm no matched call reads.
//!
//! What it recognizes is data, not code: a table of rules, each naming a
//! static method or a constructor and which of its arguments holds the
//! algorithm name or the curve, and a table of the names and curves Java
//! code writes. Both ship inside the crate.
//!
//! The rules cover the factory methods of the Java Cryptography
//! Architecture: `Cipher`, `Signature`, `KeyPairGenerator`, `KeyAgreement`,
//! `KeyFactory`, `MessageDigest`, `Mac` and `KeyGenerator`, and the
//! `ECGenParameterSpec` constructor.
//!
//! An argument is read when it is a string literal, a constant the file
//! declares, or a local variable given exactly one literal value and never
//! changed. A generator held in such a local takes the key size or curve
//! its `initialize` or `init` call sets.
//!
//! # Limits
//!
//! - Any other argument gives a finding with no algorithm: a constant
//!   declared in another file, a method's return value, a concatenation.
//! - A key size or curve is read only from a generator held in a local
//!   variable and set in the same method. Every initializer call on it
//!   counts, wherever it runs: one inside an `if`, or one after the keys
//!   are made, still sets the size.
//! - What a class inherits is not seen. Inside a nested or anonymous
//!   class, an inherited constant or member type hides one of the same
//!   name that an enclosing class declares; the enclosing one is read all
//!   the same, and may name the wrong algorithm.
//! - A constant whose name also means a key type or a family, such as
//!   `EC`, `RSA`, `DH` or `SHA`, is not reported on its own.
//! - A class is recognized by its imports within one file. A class in the
//!   same package as the file, used without an import, is not.
//! - Two kinds of type declared in another file can hide an imported
//!   class of the same name: a member type that a class inherits, and a
//!   class in the file's own package, which hides an on-demand import.
//!   Neither is seen.

mod analyzer;
mod names;
mod rules;
mod scope;

#[doc(inline)]
pub use analyzer::{Analyzer, Scan, ScanError};
#[doc(inline)]
pub use rules::RuleError;

/// The rules that ship with Shorline.
const RULES: &str = include_str!("../rules/jca.toml");

/// The algorithm names that ship with Shorline.
const NAMES: &str = include_str!("../rules/names.toml");
