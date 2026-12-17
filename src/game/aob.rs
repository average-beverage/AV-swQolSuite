//! Every byte pattern ("array of bytes") the suite scans the game's code for.
//!
//! Patterns live here, not in the tweaks, so a game update has one reviewable
//! list. Each entry says what it finds and which build it targets.
//! `_` matches any byte.

use std::fmt;

use memory_rs::generate_aob_pattern;
use memory_rs::internal::memory::MemoryPattern;
use memory_rs::internal::memory_region::MemoryRegion;

use super::{pe, version};

/// A byte pattern and where it comes from.
pub struct Aob {
    /// What the pattern is meant to find.
    pub finds: &'static str,
    /// The game build the pattern targets.
    pub version: &'static str,
    /// Extra check for a pattern that leaves an imported call's target open.
    import_call: Option<ImportCallCheck>,
    build: fn() -> MemoryPattern,
}

/// Which imported function a wildcarded `CALL qword ptr [rip+disp32]` must
/// go through for a pattern match to count.
#[derive(Clone, Copy)]
struct ImportCallCheck {
    /// Import name to look for in the module's import table.
    import: &'static str,
    /// Byte offset of the `FF 15` instruction inside the pattern.
    call_offset: usize,
}

impl Aob {
    /// The pattern, ready to scan with.
    #[must_use]
    pub fn pattern(&self) -> MemoryPattern {
        (self.build)()
    }

    /// Number of bytes the pattern covers.
    #[must_use]
    pub fn size(&self) -> usize {
        self.pattern().size
    }

    /// Where the pattern matches in `region`. It has to match exactly once.
    ///
    /// The error says what was being looked for and which build the pattern
    /// targets. Keep it raw here: [`is_no_matches`] relies on downcasting it.
    pub fn find(&self, region: &MemoryRegion) -> anyhow::Result<usize> {
        let mut matches = region.scan_aob_all_matches(&self.pattern())?;

        if let Some(check) = self.import_call {
            if !matches.is_empty() {
                let raw_count = matches.len();
                if let Some(filtered) = filter_import_calls(region, &matches, check) {
                    if filtered.is_empty() {
                        return Err(anyhow::Error::new(ScanAOBSingleError::NoImportMatches {
                            finds: self.finds,
                            version: self.version,
                            import: check.import,
                            count: raw_count,
                        }));
                    }
                    matches = filtered;
                }
            }
        }

        match matches.len() {
            1 => Ok(matches[0]),
            0 => Err(anyhow::Error::new(ScanAOBSingleError::NoMatches {
                finds: self.finds,
                version: self.version,
            })),
            count => Err(anyhow::Error::new(ScanAOBSingleError::MultipleMatches {
                finds: self.finds,
                version: self.version,
                count,
            })),
        }
    }
}

/// Keep only matches whose indirect call goes through the named import's IAT
/// slot. Returns `None` when the import table cannot be read, so the caller can
/// fall back to its raw matches and keep the single-match rule.
fn filter_import_calls(
    region: &MemoryRegion,
    matches: &[usize],
    check: ImportCallCheck,
) -> Option<Vec<usize>> {
    // SAFETY: `region` is the mapped module image that `scan_aob_all_matches`
    // has just read, so the bytes are readable for `region.size` bytes.
    let image =
        unsafe { std::slice::from_raw_parts(region.start_address as *const u8, region.size) };
    let slots = pe::iat_slots(image, region.start_address, check.import);
    if slots.is_empty() {
        return None;
    }

    Some(pe::filter_call_sites(
        image,
        region.start_address,
        matches.iter().copied(),
        check.call_offset,
        &slots,
    ))
}

/// Why a single-pattern scan did not produce exactly one address.
#[derive(Debug)]
pub enum ScanAOBSingleError {
    NoMatches {
        finds: &'static str,
        version: &'static str,
    },
    NoImportMatches {
        finds: &'static str,
        version: &'static str,
        import: &'static str,
        count: usize,
    },
    MultipleMatches {
        finds: &'static str,
        version: &'static str,
        count: usize,
    },
}

impl fmt::Display for ScanAOBSingleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoMatches { finds, version } => {
                write!(
                    f,
                    "no match for {finds} (pattern targets version {version})"
                )
            },
            Self::NoImportMatches { finds, version, import, count } => write!(
                f,
                "{count} matches for {finds}, but none call the {import} import (pattern targets version {version})"
            ),
            Self::MultipleMatches { finds, version, count } => write!(
                f,
                "{count} matches for {finds}, expected 1 (pattern targets version {version})"
            ),
        }
    }
}

impl std::error::Error for ScanAOBSingleError {}

/// True when a single-pattern scan failed only because the pattern had no
/// matches. Callers use this to decide whether an older fallback pattern is
/// safe to try; a duplicate pattern must never fall through to a different
/// patch site.
#[must_use]
pub fn is_no_matches(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<ScanAOBSingleError>(),
        Some(ScanAOBSingleError::NoMatches { .. })
    )
}

// ---------------------------------------------------------------------------------------
// dev_mode

#[rustfmt::skip]
pub const DEV_MODE_RING: Aob = Aob {
    finds: "the dev-mode ring lookup: capacity divide, ring data load, and the comparison whose JZ the tweak flips",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0xf7, 0x35, _, _, _, _,       // DIV        dword ptr [ring capacity]
        0x48, 0x8b, 0x05, _, _, _, _, // MOV        RAX,qword ptr [ring data]
        0x48, 0x39, 0x34, 0xd0,       // CMP        qword ptr [RAX + RDX*0x8],RSI
        0x74, _                       // JZ         (the tweak flips this)
    ],
};

#[rustfmt::skip]
pub const DEV_MODE_RING_LEGACY: Aob = Aob {
    finds: "the dev-mode ring comparison and its JZ, without the ring setup",
    version: version::V1_15_19,
    import_call: None,
    build: || generate_aob_pattern![
        0x48, 0x39, 0x34, 0xd0, // CMP        qword ptr [RAX + RDX*0x8],RSI
        0x74, _                 // JZ
    ],
};

// ---------------------------------------------------------------------------------------
// editor_camera_speed

#[rustfmt::skip]
pub const EDITOR_CAMERA_SPEED: Aob = Aob {
    finds: "the editor camera's shift check and the 0.2/1.0 speed select",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x80, 0xb9, _, _, _, _, 0x00, // CMP      byte ptr [RCX + shift_down],0x0
        0x74, 0x0a,                   // JZ       +0xA
        0xf3, 0x0f, 0x10, 0x2d, _, _, _, _, // MOVSS    XMM5,dword ptr [0.2]
        0xeb, 0x08,                   // JMP      +0x8
        0xf3, 0x0f, 0x10, 0x2d, _, _, _, _  // MOVSS    XMM5,dword ptr [1.0]
    ],
};

// ---------------------------------------------------------------------------------------
// editor_placement

#[rustfmt::skip]
pub const PLACEMENT_SUPPORT_CHECK: Aob = Aob {
    finds: "the entry of the editor placement support check, including the 1.15.28 vehicle load",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x48, 0x89, 0x5c, 0x24, 0x18,             // MOV      qword ptr [RSP + 0x18],RBX
        0x55, 0x56, 0x57,                         // PUSH     RBP, RSI, RDI
        0x41, 0x56, 0x41, 0x57,                   // PUSH     R14, R15
        0x48, 0x81, 0xec, 0xb0, 0x00, 0x00, 0x00, // SUB      RSP,0xb0
        0x48, 0x8b, 0x05, _, _, _, _,             // MOV      RAX,[security_cookie]
        0x48, 0x33, 0xc4,                         // XOR      RAX,RSP
        0x48, 0x89, 0x84, 0x24, _, _, _, _,       // MOV      [RSP + 0xa8],RAX
        0x4c, 0x8b, 0x99, _, _, _, _,             // MOV      R11,qword ptr [RCX + 0x1400]
        0x4d, 0x8b, 0xf9                          // MOV      R15,R9
    ],
};

#[rustfmt::skip]
pub const PLACEMENT_SUPPORT_CHECK_LEGACY: Aob = Aob {
    finds: "the entry of the editor placement support check on builds before 1.15.28",
    version: version::V1_15_19,
    import_call: None,
    build: || generate_aob_pattern![
        0x4c, 0x8b, 0xdc,                        // MOV      R11,RSP
        0x49, 0x89, 0x5b, 0x10,                  // MOV      qword ptr [R11 + local_res10],RBX
        0x49, 0x89, 0x6b, 0x18,                  // MOV      qword ptr [R11 + local_res18],RBP
        0x56,                                    // PUSH     RSI
        0x57,                                    // PUSH     RDI
        0x41, 0x54,                              // PUSH     R12
        0x41, 0x56,                              // PUSH     R14
        0x41, 0x57,                              // PUSH     R15
        0x48, 0x81, 0xec, 0xb0, 0x00, 0x00, 0x00 // SUB      RSP,0xb0
    ],
};

#[rustfmt::skip]
pub const PLACEMENT_MERGE_CHECK: Aob = Aob {
    finds: "the entry of the editor merge check",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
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
};

// ---------------------------------------------------------------------------------------
// editor_show_hidden

#[rustfmt::skip]
pub const HIDDEN_COMPONENT_CHECK_1: Aob = Aob {
    finds: "the first test of a component definition's hidden flag (0x20000000), with the JA it guards",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x48, 0xa9, 0x00, 0x00, 0x00, 0x20, // TEST       RAX,0x20000000
        0x77, 0x67                          // JA
    ],
};

#[rustfmt::skip]
pub const HIDDEN_COMPONENT_CHECK_2: Aob = Aob {
    finds: "the second hidden-flag test, including the load from [RSI+0x2b8]",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x48, 0x8b, 0x86, 0xb8, 0x02, 0x00, 0x00, // MOV        RAX,qword ptr [RSI + 0x2b8]
        0x48, 0xa9, 0x00, 0x00, 0x00, 0x20        // TEST       RAX,0x20000000
    ],
};

// ---------------------------------------------------------------------------------------
// fast_loading_animations

#[rustfmt::skip]
pub const MENU_FADE: Aob = Aob {
    finds: "the main-menu fade increment and the call before it; the displacement is read from the match",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x49, 0x8B, 0xD7,                        // MOV    RDX,R15
        0xff, 0x90, 0xf0, 0x00, 0x00, 0x00,      // CALL   qword ptr [RAX + 0xf0]
        0x41, 0xff, 0x85, _, _, _, _             // INC    dword ptr [R13 + menu_state.fade_cur]
    ],
};

#[rustfmt::skip]
pub const MENU_FADE_1_12_7: Aob = Aob {
    finds: "the main-menu fade increment on 1.12.7, where the counter is in R15",
    version: version::V1_12_7,
    import_call: None,
    build: || generate_aob_pattern![
        0x49, 0x8B, 0xD4,                        // MOV    RDX,R12
        0xff, 0x90, 0xf0, 0x00, 0x00, 0x00,      // CALL   qword ptr [RAX + 0xf0]
        0x41, 0xff, 0x87, 0x90, 0xdb, 0x0b, 0x00 // INC    dword ptr [R15 + 0xbdb90]
    ],
};

#[rustfmt::skip]
pub const MENU_FADE_1_12_6: Aob = Aob {
    finds: "the main-menu fade increment on 1.12.6, where the counter is in R14",
    version: version::V1_12_6,
    import_call: None,
    build: || generate_aob_pattern![
        0x49, 0x8B, 0xD4,                        // MOV    RDX,R12
        0xff, 0x90, 0xf0, 0x00, 0x00, 0x00,      // CALL   qword ptr [RAX + 0xf0]
        0x41, 0xff, 0x86, 0x80, 0xdb, 0x0b, 0x00 // INC    dword ptr [R14 + 0xbdb80]
    ],
};

#[rustfmt::skip]
pub const SKIP_LOADING_FINISH: Aob = Aob {
    finds: "the visual-progress == 1.0 check before the loading wheel finish animation",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x0f, 0x2e, 0xc6, // UCOMISS    XMM0,XMM6
        0x7a, 0x41,       // JP         +41
        0x75, 0x3f        // JNZ        +3f
    ],
};

// ---------------------------------------------------------------------------------------
// fullscreen

#[rustfmt::skip]
pub const FULLSCREEN_NO_MINIMIZE: Aob = Aob {
    finds: "the ShowWindow(SW_MINIMIZE) call made when the fullscreen window loses focus",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x48, 0x8b, 0x8e, 0x48, 0x03, 0x00, 0x00, // MOV        RCX,qword ptr [RSI + 0x348]
        0xba, 0x06, 0x00, 0x00, 0x00,             // MOV        EDX,0x6
        0xff, 0x15, _, _, _, _                    // CALL       qword ptr [->USER32.DLL::ShowWindow]
    ],
};

#[rustfmt::skip]
pub const FULLSCREEN_NOT_TOPMOST: Aob = Aob {
    finds: "the HWND_TOPMOST argument passed to SetWindowPos",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x8b, _, 0xe0,                        // MOV        param_1,dword ptr [RBP + local_54[12]]
        0x48, 0xc7, _, 0xff, 0xff, 0xff, 0xff // MOV        param_2,-0x1 (HWND_TOPMOST)
    ],
};

#[rustfmt::skip]
pub const FULLSCREEN_BORDERLESS: Aob = Aob {
    finds: "the WS_POPUP flag load for the fullscreen window style",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        _, 0x83, _, _, _,            // CMP (unimportant)
        0x74, _,                     // JZ (unimportant)
        0xbb, 0x00, 0x00, 0x00, 0x86 // MOV        EBX,10000110000000000000000000000000b
    ],
};

// ---------------------------------------------------------------------------------------
// map_lag

// 1.15.33 added a Sleep(10) retry loop in the audio code. The map call is
// guarded by a JZ that skips it, so match that JZ to tell the two calls apart.
// The call displacement is wildcarded, so also check its target against the
// Sleep import slot.

/// Offset of the Sleep duration immediate inside [`MAP_SLEEP`].
pub const MAP_SLEEP_MS_OFFSET: isize = 3;

#[rustfmt::skip]
pub const MAP_SLEEP: Aob = Aob {
    finds: "the Sleep(10) call in the map screen's render path",
    version: version::V1_15_33,
    import_call: Some(ImportCallCheck { import: "Sleep", call_offset: 7 }),
    build: || generate_aob_pattern![
        0x74, 0x0B,                   // JZ         +0xB (skip the Sleep call)
        0xB9, 0x0A, 0x00, 0x00, 0x00, // MOV        param_1,0xa (10)
        0xFF, 0x15, _, _, _, _,       // CALL       qword ptr [->KERNEL32.DLL::Sleep]
        0x48                          // MOV        ... (unimportant)
    ],
};

// Older builds matched the map call without the guard jump.

/// Offset of the Sleep duration immediate inside [`MAP_SLEEP_1_15_28`].
pub const MAP_SLEEP_1_15_28_MS_OFFSET: isize = 1;

#[rustfmt::skip]
pub const MAP_SLEEP_1_15_28: Aob = Aob {
    finds: "the Sleep(10) call in the map screen's render path on builds before 1.15.33",
    version: version::V1_15_28,
    import_call: Some(ImportCallCheck { import: "Sleep", call_offset: 5 }),
    build: || generate_aob_pattern![
        0xB9, 0x0A, 0x00, 0x00, 0x00, // MOV        param_1,0xa (10)
        0xFF, 0x15, _, _, _, _,       // CALL       qword ptr [->KERNEL32.DLL::Sleep]
        0x48                          // MOV        ... (unimportant)
    ],
};

// ---------------------------------------------------------------------------------------
// multithreaded_loading

#[rustfmt::skip]
pub const LOAD_ROM: Aob = Aob {
    finds: "the entry of the load_rom function",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x40, 0x55,                              // PUSH       RBP
        _,                                       // PUSH       _
        _,                                       // PUSH       _
        _,                                       // PUSH       _
        _, _,                                    // PUSH       _
        _, _,                                    // PUSH       _
        _, _,                                    // PUSH       _
        _, _,                                    // PUSH       _
        _, 0x8d, 0x6c, _, 0xe1,                  // LEA        RBP,[RSP + -0x1f]
        0x48, 0x81, 0xec, 0xf8, 0x00, 0x00, 0x00 // SUB        RSP,0xf8
    ],
};

#[rustfmt::skip]
pub const LOAD_SAVE_1_15_28: Aob = Aob {
    finds: "the entry of the load_save function on 1.15.28, including the R8 stack spill",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        _, 0x89, 0x5c, _, 0x20,                  // MOV        qword ptr [RSP + 0x20],RBX
        _, 0x89, 0x44, _, 0x18,                  // MOV        qword ptr [RSP + 0x18],R8
        _, 0x89, 0x54, _, 0x10,                  // MOV        qword ptr [RSP + 0x10],RDX
        _,                                       // PUSH       _
        _,                                       // PUSH       _
        _,                                       // PUSH       _
        _, _,                                    // PUSH       _
        _, _,                                    // PUSH       _
        _, _,                                    // PUSH       _
        _, _,                                    // PUSH       _
        _, 0x8d, 0x6c, _, 0xe1,                  // LEA        RBP,[RSP + -0x1f]
        0x48, 0x81, 0xec, 0xa0, 0x00, 0x00, 0x00 // SUB        RSP,0xa0
    ],
};

#[rustfmt::skip]
pub const LOAD_SAVE_LEGACY: Aob = Aob {
    finds: "the entry of the load_save function on builds before 1.15.28",
    version: version::V1_15_19,
    import_call: None,
    build: || generate_aob_pattern![
        _, 0x89, 0x5c, _, 0x18,                  // MOV        qword ptr [RSP + 0x18],RBX
        _, 0x89, 0x54, _, 0x10,                  // MOV        qword ptr [RSP + 0x10],RDX
        _,                                       // PUSH       _
        _,                                       // PUSH       _
        _,                                       // PUSH       _
        _, _,                                    // PUSH       _
        _, _,                                    // PUSH       _
        _, _,                                    // PUSH       _
        _, _,                                    // PUSH       _
        _, 0x8d, 0x6c, _, 0xe1,                  // LEA        RBP,[RSP + -0x1f]
        0x48, 0x81, 0xec, 0xa0, 0x00, 0x00, 0x00 // SUB        RSP,0xa0
    ],
};

// ---------------------------------------------------------------------------------------
// transform_edit

#[rustfmt::skip]
pub const UPDATE_QUATERNION: Aob = Aob {
    finds: "the entry of the update_quaternion function",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x40, 0x53,                                                // PUSH       RBX
        0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00,                  // SUB        RSP,0x80
        0x48, 0x8b, 0x05, _, _, _, _,                              // MOV        RAX,qword ptr [security_cookie]
        0x48, 0x33, 0xc4,                                          // XOR        RAX,RSP
        0x48, 0x89, 0x44, 0x24, 0x70,                              // MOV        qword ptr [RSP + local_18],RAX
        0x48, 0x8b, 0xd9,                                          // MOV        RBX,transform
        0xc7, 0x81, 0x1c, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 // MOV        dword ptr [RCX + 0x11c],0x0
    ],
};

#[rustfmt::skip]
pub const EDITOR_DESTRUCTOR: Aob = Aob {
    finds: "the vehicle editor's deleting destructor",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x48, 0x89, 0x5c, 0x24, 0x08,         // MOV        qword ptr [RSP + local_res8],RBX
        0x57,                                 // PUSH       RDI
        0x48, 0x83, 0xec, 0x20,               // SUB        RSP,0x20
        0x8b, 0xda,                           // MOV        EBX,param_2
        0x48, 0x8b, 0xf9,                     // MOV        RDI,param_1
        0xe8, _, _, _, _,                     // CALL       _
        0xf6, 0xc3, 0x01,                     // TEST       BL,0x1
        0x74, _,                              // JZ         _
        0xba, 0x30, 0x9d, 0x00, 0x00          // MOV        param_2,0x9d30 (object size)
    ],
};

#[rustfmt::skip]
pub const QUATERNION_SLERP_COPY: Aob = Aob {
    finds: "the copy that sets the editor display matrix from the interpolated quaternion",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x48, 0x8d, 0x93, 0xc0, 0x00, 0x00, 0x00, // LEA        RDX,[RBX + 0xc0]
        0x48, 0x8d, 0x4c, 0x24, 0x20,             // LEA        RCX,[RSP + 0x20]
        0xe8, _, _, _, _                          // CALL       quaternion_to_matrix3f
    ],
};

#[rustfmt::skip]
pub const TRANSFORM_SAFETY_CHECK: Aob = Aob {
    finds: "the loop-increment calculation that can become zero for stretched matrices",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x41, 0x03, 0xc6,       // ADD        EAX,R14D
        0x8b, 0x4d, 0x18,       // MOV        ECX,dword ptr [RBP + 0x18]
        0x41, 0x0f, 0xaf, 0xc9, // IMUL       ECX,R9D
        0x03, 0xc1,             // ADD        EAX,ECX
        0x99,                   // CDQ
        0x33, 0xc2,             // XOR        EAX,EDX
        0x2b, 0xc2              // SUB        EAX,EDX
    ],
};

#[rustfmt::skip]
pub const CTRL_CLICK_EYEDROP: Aob = Aob {
    finds: "the Ctrl+Click eyedrop's set_placing_component call",
    version: version::V1_15_33,
    import_call: None,
    build: || generate_aob_pattern![
        0x48, 0x8b, 0x51, 0x58,      // MOV        RDX,qword ptr [RCX + 0x58]
        0x48, 0x8b, 0x12,            // MOV        RDX,qword ptr [RDX]
        0x48, 0x8b, 0xce,            // MOV        RCX,RSI
        0xe8, _, _, _, _             // CALL       set_placing_component
    ],
};

/// Every pattern the suite scans, in tweak order. Keep this list in sync when
/// adding a pattern; the `--check` mode and any release check iterate it.
pub const ALL: &[&Aob] = &[
    &DEV_MODE_RING,
    &DEV_MODE_RING_LEGACY,
    &EDITOR_CAMERA_SPEED,
    &PLACEMENT_SUPPORT_CHECK,
    &PLACEMENT_SUPPORT_CHECK_LEGACY,
    &PLACEMENT_MERGE_CHECK,
    &HIDDEN_COMPONENT_CHECK_1,
    &HIDDEN_COMPONENT_CHECK_2,
    &MENU_FADE,
    &MENU_FADE_1_12_7,
    &MENU_FADE_1_12_6,
    &SKIP_LOADING_FINISH,
    &FULLSCREEN_NO_MINIMIZE,
    &FULLSCREEN_NOT_TOPMOST,
    &FULLSCREEN_BORDERLESS,
    &MAP_SLEEP,
    &MAP_SLEEP_1_15_28,
    &LOAD_ROM,
    &LOAD_SAVE_1_15_28,
    &LOAD_SAVE_LEGACY,
    &UPDATE_QUATERNION,
    &EDITOR_DESTRUCTOR,
    &QUATERNION_SLERP_COPY,
    &TRANSFORM_SAFETY_CHECK,
    &CTRL_CLICK_EYEDROP,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_sleep_pattern_has_guard_jump() {
        let pattern = MAP_SLEEP.pattern();
        let map_call = [
            0x74, 0x0B, 0xB9, 0x0A, 0x00, 0x00, 0x00, 0xFF, 0x15, 0x11, 0x22, 0x33, 0x44, 0x48,
        ];
        assert_eq!(pattern.size, map_call.len());
        assert!(pattern.scan(&map_call));

        let mut wrong_jump = map_call;
        wrong_jump[1] = 0x0C;
        assert!(!pattern.scan(&wrong_jump));

        let mut no_jump = map_call;
        no_jump[0] = 0x90;
        no_jump[1] = 0x90;
        assert!(!pattern.scan(&no_jump));
    }

    #[test]
    fn map_sleep_offsets_match_pattern_layout() {
        let current = MAP_SLEEP
            .import_call
            .expect("current pattern has an import check");
        assert_eq!(current.import, "Sleep");
        assert_eq!(current.call_offset, 7);
        assert_eq!(MAP_SLEEP_MS_OFFSET, 3);
        assert_eq!(MAP_SLEEP.version, version::CURRENT);

        let legacy = MAP_SLEEP_1_15_28
            .import_call
            .expect("legacy pattern has an import check");
        assert_eq!(legacy.import, "Sleep");
        assert_eq!(legacy.call_offset, 5);
        assert_eq!(MAP_SLEEP_1_15_28_MS_OFFSET, 1);
        assert_ne!(MAP_SLEEP_1_15_28.version, version::CURRENT);

        assert_eq!(MAP_SLEEP.pattern().size, 14);
        assert_eq!(MAP_SLEEP_1_15_28.pattern().size, 12);
        assert!(ALL.iter().any(|aob| std::ptr::eq(*aob, &MAP_SLEEP_1_15_28)));
    }
}
