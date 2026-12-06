//! The data model every Shorline analyzer and writer shares.
//!
//! An analyzer reads source or build files and reports each use of
//! cryptography as a [`Finding`]. A [`Policy`] gives each finding a
//! [`Verdict`]. Writers (the CBOM and SARIF crates) take findings and
//! never look at source files themselves.
//!
//! [`walk()`] lists the files of a tree, honoring `.gitignore`.

mod algorithm;
mod finding;
mod policy;
mod walk;

#[doc(inline)]
pub use algorithm::{
    Algorithm, Digest, Function, KeyDerivation, Mode, Padding, Parameters, Primitive, UnknownName,
};
#[doc(inline)]
pub use finding::{Confidence, Finding, FindingKind, LineNumber, Location, RuleId};
#[doc(inline)]
pub use policy::{Policy, Verdict};
#[doc(inline)]
pub use walk::{Listing, WalkError, walk};
