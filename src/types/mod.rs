#[repr(C)]
pub struct Transform {
    _pad1: [u8; 0x78],
    pub rotation_mat3i_prev: [i32; 9],
    pub rotation_mat3i_cur: [i32; 9],
    pub rotation_mat3f_cur: [f32; 9],
}

// Offsets are for Stormworks 1.15.28. 1.15.28 inserted 0x38 bytes above 0xab0 in the
// editor, so every field from there up moved.
#[memory_layout::memory_layout]
#[repr(C)]
pub struct GameStateEditor {
    #[field_offset(0x1460)]
    pub place_transform: Transform,
    #[field_offset(0x15b8)]
    pub placing_flip_type: *mut (),
    #[field_offset(0x15c0)]
    pub flip_parent: FlipParent,
    #[field_offset(0x2728)]
    pub dev_ui_visible: bool,
}

#[memory_layout::memory_layout]
#[repr(C)]
pub struct FlipParent {
    #[field_offset(0x1e8)]
    pub cur_flip: u8,
}

#[memory_layout::memory_layout]
#[repr(C)]
pub struct ComponentBase {
    #[field_offset(0x30)]
    pub matrix: [i32; 9],
    #[field_offset(0x58)]
    pub flip_type: *mut (),
}
