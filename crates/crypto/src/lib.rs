//! NullDrop crypto core.
//!
//! Phase 00 placeholder. The wire format is defined normatively in
//! `docs/FORMAT.md`; implementation begins in Phase 01
//! (`harness/phase-01-crypto-core.md`).

#![forbid(unsafe_code)]

pub mod format;

/// Wire format version this crate targets (see `docs/FORMAT.md`).
pub const FORMAT_VERSION: u8 = format::VERSION;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_version_is_v1() {
        assert_eq!(FORMAT_VERSION, 1);
    }
}
