use anyhow::Context;
use memory_rs::generate_aob_pattern;

use super::{is_no_matches, Defaults, InjectAt, Tweak, TweakConfig};

const DEV_MODE_DEFAULTS: Defaults<bool> = Defaults::new(false, false);

pub struct DevModeTweak;

impl TweakConfig for DevModeTweak {
    const CONFIG_ID: &'static str = "dev_mode_tweak";
}

impl Tweak for DevModeTweak {
    fn new(builder: &mut super::TweakBuilder) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        // 1.15.28 has the same CMP/JZ in the placement support check, over a ring reached
        // through registers instead, so the short pattern matches twice. The longer pattern
        // pins the global id ring and still ends on the JZ we want to flip.
        #[rustfmt::skip]
        let new_pattern = generate_aob_pattern![
            0xf7, 0x35, _, _, _, _,       // DIV        dword ptr [ring capacity]
            0x48, 0x8b, 0x05, _, _, _, _, // MOV        RAX,qword ptr [ring data]
            0x48, 0x39, 0x34, 0xd0,       // CMP        qword ptr [RAX + RDX*0x8],RSI
            0x74, _                       // JZ         (the injection flips this, two bytes from the end)
        ];

        #[rustfmt::skip]
        let legacy_pattern = generate_aob_pattern![
            0x48, 0x39, 0x34, 0xd0, // CMP        qword ptr [RAX + RDX*0x8],RSI
            0x74, _                 // JZ
        ];

        let inject = builder
            .injection(
                &new_pattern,
                // replace the JZ (the pattern's last instruction) with JNZ
                vec![0x75],
                InjectAt::EndOffset(-1),
            )
            .or_else(|err| {
                if !is_no_matches(&err) {
                    return Err(err);
                }
                builder.injection(
                    &legacy_pattern,
                    // replace the JZ with JNZ
                    vec![0x75],
                    InjectAt::StartOffset(4),
                )
            })
            .context("Error finding dev mode addr")?;

        builder
            .toggle("Dev Mode (reload main menu)", DEV_MODE_DEFAULTS)
            .tooltip("Enables developer tools on the main menu.\nOpen a save then quit to menu to reload.")
            .config_key("dev_mode")
            .injection(inject, false)
            .build()?;

        Ok(Self)
    }
}
