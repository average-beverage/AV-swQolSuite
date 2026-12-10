//! Named game offsets that are not part of a typed layout.
//!
//! Editor field offsets live in [`crate::game::types`] beside their structs. These
//! are bare addresses used by patched code, so they are kept here with the
//! build that last needed a different value.

/// `MENU_FADE_CUR`, the main-menu fade counter incremented by the custom fades.
pub mod menu_fade {
    pub const V1_15_28: usize = 0xbdeb0;
    pub const V1_15_19: usize = 0xbdcf0;
    pub const V1_12_7: usize = 0xbdb90;
    pub const V1_12_6: usize = 0xbdb80;
}
