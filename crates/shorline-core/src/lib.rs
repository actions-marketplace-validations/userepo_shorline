//! The data model every Shorline analyzer and writer shares.
//!
//! An analyzer reads source or build files and reports each use of
//! cryptography as a [`Finding`]: an algorithm or a [`Protocol`] seen in
//! source, or a [`Library`] a build file declares. A [`Policy`] gives each
//! algorithm and protocol a [`Verdict`], and says why as a [`Concern`].
//! Where NIST no longer approves one way of using RSA, and says so by name,
//! the concern holds that [`Variant`] and not the algorithm.
//! [`Policy::nist_note`] says when NIST retires SHA-1, for a use of it that
//! is fine.
//! Writers (the CBOM crate, and the SARIF writer of the command line) take
//! findings and never look at source files themselves.
//!
//! A key-derivation function that code runs by itself is an [`Algorithm`],
//! such as [`Algorithm::Pbkdf2`], with its hash in [`Parameters::digest`].
//! One inside another scheme is a part of that scheme's [`Parameters`]: a
//! [`Kdf`] after key agreement, or the [`KeyDerivation`] of a cipher keyed
//! from a password.
//!
//! [`walk()`] lists the files of a tree, honoring `.gitignore`. [`Exclude`]
//! tells which of them a user wants left out of the results.
//!
//! The API is not stable: any 0.x release can change it, so pin an exact
//! version.

mod algorithm;
mod exclude;
mod finding;
mod library;
mod policy;
mod protocol;
mod walk;

#[doc(inline)]
pub use algorithm::{
    Algorithm, Digest, Function, Kdf, KeyDerivation, Mode, Padding, Parameters, Primitive,
    UnknownName,
};
#[doc(inline)]
pub use exclude::{Exclude, PatternError};
#[doc(inline)]
pub use finding::{Confidence, Finding, FindingKind, LineNumber, Location, RuleId};
#[doc(inline)]
pub use library::{Ecosystem, Library};
#[doc(inline)]
pub use policy::{Concern, Policy, Variant, Verdict};
#[doc(inline)]
pub use protocol::Protocol;
#[doc(inline)]
pub use walk::{Listing, Skipped, WalkError, walk};
