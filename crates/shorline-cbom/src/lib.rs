//! Writers that turn Shorline findings into reports.
//!
//! [`write_cyclonedx_json`] writes a CycloneDX 1.6 CBOM: one
//! `cryptographic-asset` component per distinct algorithm variant, with
//! every place it was seen listed as evidence, and a root component that
//! depends on each of them.
//!
//! The writer validates the document against the specification before it
//! writes a byte, and sorts everything it emits, so the same findings
//! always produce the same document.

mod cyclonedx;

#[doc(inline)]
pub use cyclonedx::{BomOptions, WriteError, write_cyclonedx_json};
