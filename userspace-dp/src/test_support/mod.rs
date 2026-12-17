//! #17152: crate-wide `#[cfg(test)]` support shared by unrelated gates.
//!
//! Declared `#[cfg(test)]`-only in `main.rs`; nothing here is compiled
//! into production builds.

mod cfg_test_blanker;
pub(crate) mod source_scan;
