use anyhow::Context;
use memory_rs::generate_aob_pattern;

use super::{is_no_matches, Defaults, InjectAt, Tweak, TweakConfig};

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
        #[rustfmt::skip]
        let support_check_1_15_28 = generate_aob_pattern![
            0x48, 0x89, 0x5c, 0x24, 0x18,             // MOV      qword ptr [RSP + 0x18],RBX
            0x55, 0x56, 0x57,                         // PUSH     RBP, RSI, RDI
            0x41, 0x56, 0x41, 0x57,                   // PUSH     R14, R15
            0x48, 0x81, 0xec, 0xb0, 0x00, 0x00, 0x00, // SUB      RSP,0xb0
            0x48, 0x8b, 0x05, _, _, _, _,             // MOV      RAX,[security_cookie]
            0x48, 0x33, 0xc4,                         // XOR      RAX,RSP
            0x48, 0x89, 0x84, 0x24, _, _, _, _,       // MOV      [RSP + 0xa8],RAX
            0x4c, 0x8b, 0x99, _, _, _, _,             // MOV      R11,qword ptr [RCX + 0x1400] (editor->vehicle)
            0x4d, 0x8b, 0xf9                          // MOV      R15,R9
        ];

        #[rustfmt::skip]
        let support_check_legacy = generate_aob_pattern![
            0x4c, 0x8b, 0xdc,                        // MOV      R11,RSP
            0x49, 0x89, 0x5b, 0x10,                  // MOV      qword ptr [R11 + local_res10],RBX
            0x49, 0x89, 0x6b, 0x18,                  // MOV      qword ptr [R11 + local_res18],RBP
            0x56,                                    // PUSH     RSI
            0x57,                                    // PUSH     RDI
            0x41, 0x54,                              // PUSH     R12
            0x41, 0x56,                              // PUSH     R14
            0x41, 0x57,                              // PUSH     R15
            0x48, 0x81, 0xec, 0xb0, 0x00, 0x00, 0x00 // SUB      RSP,0xb0
        ];

        #[rustfmt::skip]
        let disable_support_check_inject = builder
            .injection(
                &support_check_1_15_28,
                // basically just early exit `return true`
                vec![
                    0xB0, 0x01, // MOV  al,01
                    0xC3,       // RET
                ],
                InjectAt::Start,
            )
            .or_else(|err| {
                if !is_no_matches(&err) {
                    return Err(err);
                }
                builder.injection(
                    &support_check_legacy,
                    vec![
                        0xB0, 0x01, // MOV  al,01
                        0xC3,       // RET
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

        #[rustfmt::skip]
        let disable_merge_check_inject = builder.injection(
            // The start of the function that determines if a merge is valid
            generate_aob_pattern![
                0x48, 0x8b, 0xc4,                        // MOV        RAX,RSP
                0x4c, 0x89, 0x40, 0x18,                  // MOV        qword ptr [RAX + local_res18],R8
                0x48, 0x89, 0x50, 0x10,                  // MOV        qword ptr [RAX + local_res10],RDX
                0x48, 0x89, 0x48, 0x08,                  // MOV        qword ptr [RAX + local_res8],RCX
                0x55,                                    // PUSH       RBP
                0x56,                                    // PUSH       RSI
                0x57,                                    // PUSH       RDI
                0x41, 0x54,                              // PUSH       R12
                0x48, 0x81, 0xec, 0xf8, 0x00, 0x00, 0x00 // SUB        RSP,0xf8
            ],
            // basically just early exit `return true`
            vec![
                0xB0, 0x01, // MOV  al,01
                0xC3, // RET
            ],
            InjectAt::Start,
        ).context("Error finding merge check function")?;

        builder
            .toggle("Disable Merge Check", MERGE_CHECK_DEFAULTS)
            .tooltip("Normally two subgrids must be touching in order to merge them.\nThis disables that check.")
            .config_key("disable_merge_check")
            .injection(disable_merge_check_inject, false)
            .build()?;

        Ok(Self)
    }
}
