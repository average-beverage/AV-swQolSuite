//! Game builds that patterns in [`super::aob`] target.

pub const V1_15_33: &str = "1.15.33";
pub const V1_15_28: &str = "1.15.28";
pub const V1_15_19: &str = "1.15.19";
pub const V1_12_7: &str = "1.12.7";
pub const V1_12_6: &str = "1.12.6";

/// The build the current patterns must match. `--check` fails if one does not.
pub const CURRENT: &str = V1_15_33;
