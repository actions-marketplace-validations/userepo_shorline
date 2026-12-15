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
//! `KeyFactory`, `SecretKeyFactory`, `MessageDigest`, `Mac`, `KeyGenerator`
//! and `KEM`, and the `ECGenParameterSpec` constructor. They also cover
//! BouncyCastle's own API: its engines, integrated encryption, modes,
//! paddings, signers, agreements, key encapsulation, key pair generators,
//! MACs, digests and curve lookups, built with `new` or with a static
//! `newInstance()`, and the `JcaContentSignerBuilder` of its PKIX library.
//!
//! An argument is read when it is a string literal, a constant the file
//! declares, or a local variable whose values are known where it is read.
//! It can also hold several names: a local set in several branches, the
//! two sides of a `?:`, or a call to a method of the file that returns one
//! of several. Each name it can hold is a finding of its own. A generator
//! held in a local given one value takes the key size or curve its
//! `initialize` or `init` call sets. A curve is read as a name is, when it
//! has only one value. A size is read from a number, or from a constant
//! or a local that holds one number.
//!
//! BouncyCastle code builds one object from others: an engine inside a
//! mode, a digest inside a signer. What is built inline as such an
//! argument folds into one finding: `new GCMBlockCipher(new AESEngine())`
//! is AES in GCM.
//!
//! # Limits
//!
//! - Any other argument gives a finding with no algorithm: a constant
//!   declared in another file, a parameter, a concatenation, or what a
//!   method returns, unless the method is of this file, cannot be
//!   overridden, and returns names itself. A method is not read when
//!   another of its name takes the same number of parameters or a
//!   variable number, or when it has no body. In a class that extends
//!   another, a call with arguments is not followed: the class may
//!   inherit a method that fits them better. One inherited from an
//!   interface is not looked for, so such a call is read from the class's
//!   own method.
//! - A local's values are those given before the read that no later
//!   assignment in the same block, or in a `case` group they fall into,
//!   replaces. One given in another branch of
//!   the `if` or `switch` that holds the read, or after it, leaves the
//!   argument unknown. One given where it cannot reach the read in some
//!   other way, such as before a `return`, is still counted.
//! - A generator whose name can be one of several takes no key size.
//! - A call to a method of this file by its name alone, inside a class
//!   nested in the method's class, is not followed: the nested class may
//!   inherit a method of that name.
//! - More than 8 names, a local set in more than 32 places, a chain of
//!   more than 8 names that each hold the next, or a value that takes
//!   more than 64 branches, returns and names to read leaves the argument
//!   unknown.
//! - A key size or curve is read only from a generator held in a local
//!   variable and set in the same method. Every initializer call on it
//!   counts, wherever it runs: one inside an `if`, or one after the keys
//!   are made, still sets the size.
//! - A BouncyCastle class that takes its algorithm from the engine or
//!   signer it is given, such as a mode, a padding, `CMac`, `GMac` or
//!   `DSADigestSigner`, is not reported when that engine is built
//!   elsewhere, such as in a local or in either branch of a `?:`. The
//!   engine is, where it is built.
//! - An engine no rule names is not reported on its own. A class that
//!   takes its algorithm from such an engine, built inline, is a finding
//!   with no algorithm, and a digest passed beside the engine is reported
//!   on its own.
//! - A class whose algorithm has no family, such as `RIPEMD160Digest`, is
//!   a finding with no verdict. Built inline as the digest another class
//!   hashes with, it does not fold in: that class is reported with no
//!   digest, and the digest beside it. Built inline as a part, such as
//!   OAEP's hash or a mask hash, it folds in and is not reported.
//! - A curve looked up by name reaches a BouncyCastle key pair generator
//!   through other objects, so it is reported on its own, and the
//!   generator as EC with no curve.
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
//!
//! # Maven build files
//!
//! A [`MavenAnalyzer`] reports, at low confidence, each dependency a
//! `pom.xml` declares on a library that implements cryptography, from a
//! table of about twenty that ships inside the crate. Each [`Pom`] is read
//! on its own, then the analyzer works out versions across all of them;
//! [`MavenAnalyzer::findings`] says how, and what it leaves unknown.
//!
//! # Gradle build files
//!
//! A [`GradleAnalyzer`] does the same for Gradle builds: the dependencies
//! that build scripts in either DSL declare, the libraries of version
//! catalogs, and what each `gradle.lockfile` says Gradle resolved, which
//! includes libraries other libraries bring in.
//! [`GradleAnalyzer::findings`] says how versions are found.

mod analyzer;
mod gradle;
mod libraries;
mod lines;
mod maven;
mod names;
mod rules;
mod scope;

#[doc(inline)]
pub use analyzer::{Analyzer, Scan, ScanError};
#[doc(inline)]
pub use gradle::{GradleAnalyzer, GradleError, GradleFile, is_gradle_file};
#[doc(inline)]
pub use maven::{MavenAnalyzer, Pom, PomError, is_pom};
#[doc(inline)]
pub use rules::RuleError;

/// The largest build file Shorline reads, in bytes. A larger file is
/// skipped: real build files are well under 1 MB.
pub const MAX_BUILD_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The rules that ship with Shorline: the JCA's, then BouncyCastle's.
const RULES: &str = concat!(
    include_str!("../rules/jca.toml"),
    "\n",
    include_str!("../rules/bouncycastle.toml"),
);

/// The algorithm names that ship with Shorline.
const NAMES: &str = include_str!("../rules/names.toml");

/// The crypto libraries that ship with Shorline, by Maven coordinates.
const LIBRARIES: &str = include_str!("../rules/libraries.toml");
