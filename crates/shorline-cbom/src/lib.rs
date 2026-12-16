//! Writers that turn Shorline findings into reports.
//!
//! [`write_cyclonedx_json`] writes a CycloneDX 1.6 CBOM: one
//! `cryptographic-asset` component per distinct algorithm variant and use,
//! per size of the keys built for an algorithm, and per version of a
//! protocol, and one `library` component per crypto library and version.
//! Each lists every place it was seen as evidence, and a root component
//! depends on all of them. Each asset carries Shorline's verdict as
//! `shorline:` properties; a library has no verdict.
//!
//! The writer validates the document against the specification before it
//! writes a byte, and sorts everything it emits, so the same findings
//! always produce the same document.
//!
//! The API is not stable: any 0.x release can change it, so pin an exact
//! version.

mod cyclonedx;

#[doc(inline)]
pub use cyclonedx::{BomOptions, WriteError, asset_name, write_cyclonedx_json};
