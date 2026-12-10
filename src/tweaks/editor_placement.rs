use anyhow::Context;

use crate::game::{aob, is_no_matches};

use super::{Defaults, InjectAt, Tweak, TweakConfig};

const SUPPORT_CHECK_DEFAULTS: Defaults<bool> = Defaults::new(true, false);
const MERGE_CHECK_DEFAULTS: Defaults<bool> = Defaults::new(true, false);

pub struct EditorPlacementTweak;

impl TweakConfig for EditorPlacementTweak {
    const CONFIG_ID: &'static str = "editor_placement_tweak";
}

impl Tweak for EditorPlacementTweak {
    fn new(builder: &mut super::TweakBuilder) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        builder.set_category(Some("Editor"));

        // --- support check

        // 1.15.28 starts the function by checking that the target body is still in the
        // vehicle, so the old prologue no longer matches. Try the new one first and keep
        // the old one as a fallback for older game builds.
        let disable_support_check_inject = builder
            .injection(
                &aob::PLACEMENT_SUPPORT_CHECK,
                // basically just early exit `return true`
                vec![
                    0xB0, 0x01, // MOV  al,01
                    0xC3, // RET
                ],
                InjectAt::Start,
            )
            .or_else(|err| {
                if !is_no_matches(&err) {
                    return Err(err);
                }
                builder.injection(
                    &aob::PLACEMENT_SUPPORT_CHECK_LEGACY,
                    vec![
                        0xB0, 0x01, // MOV  al,01
                        0xC3, // RET
                    ],
                    InjectAt::Start,
                )
            })
            .context("Error finding placement support check function")?;

        builder
            .toggle("Disable Placement Support Check", SUPPORT_CHECK_DEFAULTS)
            .tooltip("Normally many parts (eg. pipes) need support on a side in order to place them.\nThis disables that check.")
            .config_key("disable_placement_support_check")
            .injection(disable_support_check_inject, false)
            .build()?;

        // --- merge check

        let disable_merge_check_inject = builder
            .injection(
                &aob::PLACEMENT_MERGE_CHECK,
                // basically just early exit `return true`
                vec![
                    0xB0, 0x01, // MOV  al,01
                    0xC3, // RET
                ],
                InjectAt::Start,
            )
            .context("Error finding merge check function")?;

        builder
            .toggle("Disable Merge Check", MERGE_CHECK_DEFAULTS)
            .tooltip("Normally two subgrids must be touching in order to merge them.\nThis disables that check.")
            .config_key("disable_merge_check")
            .injection(disable_merge_check_inject, false)
            .build()?;

        Ok(Self)
    }
}
