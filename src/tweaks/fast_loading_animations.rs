use std::arch::naked_asm;

use anyhow::Context;
use memory_rs::internal::injections::Injection;

use crate::game::{aob, is_no_matches, offsets, Aob};

use super::{Defaults, InjectAt, Tweak, TweakConfig};

const FAST_MENU_FADE_DEFAULTS: Defaults<bool> = Defaults::new(true, false);
const SKIP_LOAD_FINISH_DEFAULTS: Defaults<bool> = Defaults::new(true, false);

/// Offset of the `INC dword ptr [reg + disp32]` displacement in the matched pattern.
const FADE_DISP_OFFSET: usize = 12;

pub struct FastLoadingAnimationsTweak;

impl TweakConfig for FastLoadingAnimationsTweak {
    const CONFIG_ID: &'static str = "fast_loading_animations_tweak";
}

impl Tweak for FastLoadingAnimationsTweak {
    #[allow(clippy::too_many_lines)]
    fn new(builder: &mut super::TweakBuilder) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        builder.set_category(Some("Performance"));

        // --- main menu fading

        // ```
        // ... // some junk because I need more space to inject
        // menu_state.fade_cur++;
        // ```
        //
        // Since 1.13.1 the counter is at `[r13 + disp]`, and the displacement moves between
        // game updates (0xbdcf0 on 1.15.19/1.15.27, 0xbdeb0 on 1.15.28). The pattern
        // wildcards it and the displacement is read from the match, so the right increment
        // function is picked without hardcoding a version.
        let menu_fade_injection = (|| -> anyhow::Result<Injection> {
            match builder.find(&aob::MENU_FADE) {
                Ok(addr) => {
                    let disp = unsafe { *((addr + FADE_DISP_OFFSET) as *const i32) } as isize;
                    let fade_fn = match disp.cast_unsigned() {
                        offsets::menu_fade::V1_15_28 => custom_fade_1_15_28 as *const () as usize,
                        offsets::menu_fade::V1_15_19 => custom_fade_1_15_19 as *const () as usize,
                        _ => anyhow::bail!(
                            "Unknown menu fade counter offset {disp:#x} (pattern matched, but this game build is not supported yet)"
                        ),
                    };

                    return build_menu_fade_injection(&aob::MENU_FADE, addr, fade_fn);
                }
                Err(err) if !is_no_matches(&err) => return Err(err),
                Err(_) => {}
            }

            // 1.12.7 and older: the counter is in r15 (r14 on 1.12.6).
            if let Ok(addr) = builder.find(&aob::MENU_FADE_1_12_7) {
                build_menu_fade_injection(
                    &aob::MENU_FADE_1_12_7,
                    addr,
                    custom_fade_1_12_7 as *const () as usize,
                )
            } else {
                let addr = builder
                    .find(&aob::MENU_FADE_1_12_6)
                    .context("(1.12.6 fallback)")?;
                build_menu_fade_injection(
                    &aob::MENU_FADE_1_12_6,
                    addr,
                    custom_fade_1_12_6 as *const () as usize,
                )
            }
        })()
        .context("Error finding menu fade addr")?;

        builder
            .toggle("Fast Main Menu Fade", FAST_MENU_FADE_DEFAULTS)
            .tooltip("Speeds up the main menu loading fade")
            .config_key("fast_main_menu_fade")
            .injection(menu_fade_injection, false)
            .build()?;

        // --- skip loading wheel finish animation

        let skip_load_finish_injection = builder
            .injection(
                &aob::SKIP_LOADING_FINISH,
                // NOP the JNZ
                vec![0x90, 0x90],
                InjectAt::End,
            )
            .context("Error finding skip load finish addr")?;

        builder
            .toggle("Skip Loading Finish Animation", SKIP_LOAD_FINISH_DEFAULTS)
            .tooltip("Skips the animation of the progress bar going to 100%")
            .config_key("skip_loading_finish_animation")
            .injection(skip_load_finish_injection, false)
            .build()?;

        Ok(Self)
    }
}

/// Builds the call to `fade_fn` at `addr`. The sequence is the classic
/// `CALL [RIP+2]; JMP +8; <absolute function pointer>` trick, padded to the matched
/// instruction length so no bytes of the original code are left half-overwritten.
fn build_menu_fade_injection(aob: &Aob, addr: usize, fade_fn: usize) -> anyhow::Result<Injection> {
    anyhow::ensure!(
        aob.size() == 16,
        "Unexpected menu fade pattern size {}",
        aob.size()
    );

    let mut inject = vec![0xff, 0x15, 0x02, 0x00, 0x00, 0x00, 0xeb, 0x08];
    inject.extend_from_slice(&(fade_fn as u64).to_le_bytes());
    anyhow::ensure!(inject.len() == aob.size());

    Ok(Injection::new(addr, inject))
}

// The injected calls run with the game's stack, and the function they call uses shadow
// space. Reserve it, or the callee would overwrite our return address.
#[unsafe(naked)]
extern "system" fn custom_fade_1_15_28() {
    naked_asm!(
        "sub rsp, 0x28",
        "mov rdx, r15",
        "call qword ptr [rax + 0xf0]",
        "add dword ptr [r13 + 0xbdeb0], 15",
        "add rsp, 0x28",
        "ret",
    );
}

#[unsafe(naked)]
extern "system" fn custom_fade_1_15_19() {
    naked_asm!(
        "sub rsp, 0x28",
        "mov rdx, r15",
        "call qword ptr [rax + 0xf0]",
        "add dword ptr [r13 + 0xbdcf0], 15",
        "add rsp, 0x28",
        "ret",
    );
}

#[unsafe(naked)]
extern "system" fn custom_fade_1_12_7() {
    naked_asm!(
        "sub rsp, 0x28",
        "mov rdx, r12",
        "call qword ptr [rax + 0xf0]",
        "add dword ptr [r15 + 0xbdb90], 15",
        "add rsp, 0x28",
        "ret",
    );
}

#[unsafe(naked)]
extern "system" fn custom_fade_1_12_6() {
    naked_asm!(
        "sub rsp, 0x28",
        "mov rdx, r12",
        "call qword ptr [rax + 0xf0]",
        "add dword ptr [r14 + 0xbdb80], 15",
        "add rsp, 0x28",
        "ret",
    );
}
