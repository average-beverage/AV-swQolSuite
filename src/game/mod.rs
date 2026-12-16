//! What the suite knows about the game build: its byte patterns, named offsets,
//! and typed layouts.
//!
//! Tweaks decide what to patch and which bytes to write. This module owns the
//! version-specific knowledge, so a game update has one place to review.

pub mod aob;
pub mod offsets;
mod pe;
pub mod types;
pub mod version;

pub use aob::{is_no_matches, Aob, ScanAOBSingleError};
