//! Read import and call targets from the game module image.
//!
//! `image` is a PE32+ image as mapped in memory at `base`, so RVAs are byte
//! offsets into the slice. Every read is bounds-checked; bad or unusual headers
//! give an empty result instead of a panic.

const IMAGE_DOS_SIGNATURE: u16 = 0x5a4d;
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
const OPTIONAL_HEADER_PE32_PLUS: u16 = 0x20b;
const DOS_LFANEW_OFFSET: usize = 0x3c;
const PE_SIGNATURE_SIZE: usize = 4;
const COFF_HEADER_SIZE: usize = 20;
const OPTIONAL_HEADER_OFFSET: usize = PE_SIGNATURE_SIZE + COFF_HEADER_SIZE;
const DATA_DIRECTORY_OFFSET: usize = 112;
const DATA_DIRECTORY_ENTRY_SIZE: usize = 8;
const IMPORT_DIRECTORY_INDEX: usize = 1;
const IMPORT_DESCRIPTOR_SIZE: usize = 20;
const IMPORT_DESCRIPTOR_ORIGINAL_FIRST_THUNK_OFFSET: usize = 0;
const IMPORT_DESCRIPTOR_NAME_OFFSET: usize = 12;
const IMPORT_DESCRIPTOR_FIRST_THUNK_OFFSET: usize = 16;
const IMPORT_BY_NAME_HINT_SIZE: usize = 2;
const THUNK_SIZE: usize = 8;
const ORDINAL_FLAG_64: u64 = 1 << 63;
const CALL_OPCODE_SIZE: usize = 2;
const CALL_INSTRUCTION_SIZE: usize = 6;
const DISPLACEMENT_SIZE: usize = 4;
const MAX_IMPORT_DESCRIPTORS: usize = 4096;
const MAX_THUNKS_PER_DESCRIPTOR: usize = 65_536;
const MAX_IMPORT_NAME_LEN: usize = 256;

/// IAT slot addresses in `image` that import `import` by name.
///
/// Returns an empty list when the image is not PE32+, has no import table, or
/// the table cannot be read.
#[must_use]
pub fn iat_slots(image: &[u8], base: usize, import: &str) -> Vec<usize> {
    let mut slots = Vec::new();

    if u16_at(image, 0) != Some(IMAGE_DOS_SIGNATURE) {
        return slots;
    }
    let Some(pe_offset) = u32_at(image, DOS_LFANEW_OFFSET).map(|value| value as usize) else {
        return slots;
    };
    if u32_at(image, pe_offset) != Some(IMAGE_NT_SIGNATURE) {
        return slots;
    }

    let optional_header = pe_offset + OPTIONAL_HEADER_OFFSET;
    if u16_at(image, optional_header) != Some(OPTIONAL_HEADER_PE32_PLUS) {
        return slots;
    }

    // The import table is data directory index 1.
    let directory = optional_header
        + DATA_DIRECTORY_OFFSET
        + IMPORT_DIRECTORY_INDEX * DATA_DIRECTORY_ENTRY_SIZE;
    let Some(import_rva) = u32_at(image, directory).map(|value| value as usize) else {
        return slots;
    };
    let Some(import_size) = u32_at(image, directory + 4).map(|value| value as usize) else {
        return slots;
    };
    if import_rva == 0 || import_size == 0 {
        return slots;
    }

    let wanted = import.as_bytes();
    let descriptor_count = (import_size / IMPORT_DESCRIPTOR_SIZE).min(MAX_IMPORT_DESCRIPTORS);
    for index in 0..descriptor_count {
        let Some(descriptor) = index
            .checked_mul(IMPORT_DESCRIPTOR_SIZE)
            .and_then(|offset| import_rva.checked_add(offset))
        else {
            break;
        };
        let Some(original_first_thunk) = u32_at(
            image,
            descriptor + IMPORT_DESCRIPTOR_ORIGINAL_FIRST_THUNK_OFFSET,
        )
        .map(|value| value as usize) else {
            break;
        };
        let Some(name_rva) =
            u32_at(image, descriptor + IMPORT_DESCRIPTOR_NAME_OFFSET).map(|value| value as usize)
        else {
            break;
        };
        let Some(first_thunk) = u32_at(image, descriptor + IMPORT_DESCRIPTOR_FIRST_THUNK_OFFSET)
            .map(|value| value as usize)
        else {
            break;
        };

        if original_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        if original_first_thunk != 0 && first_thunk != 0 {
            add_import_slots(
                image,
                base,
                original_first_thunk,
                first_thunk,
                wanted,
                &mut slots,
            );
        }
    }

    slots.sort_unstable();
    slots.dedup();
    slots
}

fn add_import_slots(
    image: &[u8],
    base: usize,
    lookup_rva: usize,
    iat_rva: usize,
    wanted: &[u8],
    slots: &mut Vec<usize>,
) {
    for index in 0..MAX_THUNKS_PER_DESCRIPTOR {
        let Some(entry_rva) = index
            .checked_mul(THUNK_SIZE)
            .and_then(|offset| lookup_rva.checked_add(offset))
        else {
            break;
        };
        let Some(entry) = u64_at(image, entry_rva) else {
            break;
        };
        if entry == 0 {
            break;
        }
        // Ordinal imports have the top bit set and no name to compare.
        if entry & ORDINAL_FLAG_64 != 0 {
            continue;
        }
        let Ok(name_rva) = u32::try_from(entry) else {
            continue;
        };
        let Some(name_offset) = (name_rva as usize).checked_add(IMPORT_BY_NAME_HINT_SIZE) else {
            continue;
        };
        let Some(import_name) = cstr_at(image, name_offset, MAX_IMPORT_NAME_LEN) else {
            continue;
        };
        if import_name != wanted {
            continue;
        }
        if let Some(slot_offset) = index
            .checked_mul(THUNK_SIZE)
            .and_then(|offset| iat_rva.checked_add(offset))
            .and_then(|offset| base.checked_add(offset))
        {
            slots.push(slot_offset);
        }
    }
}

/// Target address of a `CALL qword ptr [rip+disp32]` at `call_offset` inside
/// the match at `site`.
///
/// The call is `FF 15 <disp32>` and is 6 bytes long, so the next instruction is
/// at `site + call_offset + 6`.
#[must_use]
pub fn call_target(image: &[u8], base: usize, site: usize, call_offset: usize) -> Option<usize> {
    let call_file_offset = site.checked_sub(base)?.checked_add(call_offset)?;
    let opcode = image.get(call_file_offset..call_file_offset.checked_add(CALL_OPCODE_SIZE)?)?;
    if opcode[0] != 0xff || opcode[1] != 0x15 {
        return None;
    }
    let displacement_offset = call_file_offset.checked_add(CALL_OPCODE_SIZE)?;
    let bytes =
        image.get(displacement_offset..displacement_offset.checked_add(DISPLACEMENT_SIZE)?)?;
    let displacement = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let next_instruction = site
        .checked_add(call_offset)?
        .checked_add(CALL_INSTRUCTION_SIZE)?;
    Some(next_instruction.wrapping_add_signed(displacement as isize))
}

/// Keep the matches whose call target is one of `slots`.
#[must_use]
pub fn filter_call_sites(
    image: &[u8],
    base: usize,
    sites: impl IntoIterator<Item = usize>,
    call_offset: usize,
    slots: &[usize],
) -> Vec<usize> {
    sites
        .into_iter()
        .filter(|&site| {
            call_target(image, base, site, call_offset)
                .is_some_and(|target| slots.contains(&target))
        })
        .collect()
}

fn u16_at(image: &[u8], offset: usize) -> Option<u16> {
    let bytes = image.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(image: &[u8], offset: usize) -> Option<u32> {
    let bytes = image.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(image: &[u8], offset: usize) -> Option<u64> {
    let bytes = image.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn cstr_at(image: &[u8], offset: usize, max_len: usize) -> Option<&[u8]> {
    let tail = image.get(offset..)?;
    let end = tail.iter().take(max_len).position(|&byte| byte == 0)?;
    Some(&tail[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: usize = 0x1_4000_0000;

    /// A PE32+ image with imports `Sleep`, `malloc`, and ordinal 7.
    fn test_image() -> Vec<u8> {
        let mut image = vec![0u8; 0x600];

        // DOS and NT headers.
        image[0..2].copy_from_slice(&IMAGE_DOS_SIGNATURE.to_le_bytes());
        image[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        image[0x80..0x84].copy_from_slice(&IMAGE_NT_SIGNATURE.to_le_bytes());
        let optional = 0x80 + 24;
        image[optional..optional + 2].copy_from_slice(&OPTIONAL_HEADER_PE32_PLUS.to_le_bytes());

        // Import directory at RVA 0x200.
        let directory =
            optional + DATA_DIRECTORY_OFFSET + IMPORT_DIRECTORY_INDEX * DATA_DIRECTORY_ENTRY_SIZE;
        image[directory..directory + 4].copy_from_slice(&0x200u32.to_le_bytes());
        image[directory + 4..directory + 8].copy_from_slice(&40u32.to_le_bytes());

        // One descriptor: ILT at 0x240, IAT at 0x280, names at 0x300.
        let descriptor = 0x200;
        image[descriptor..descriptor + 4].copy_from_slice(&0x240u32.to_le_bytes());
        image[descriptor + 12..descriptor + 16].copy_from_slice(&0x300u32.to_le_bytes());
        image[descriptor + 16..descriptor + 20].copy_from_slice(&0x280u32.to_le_bytes());

        // Thunks: Sleep, malloc, ordinal 7, terminator.
        image[0x240..0x248].copy_from_slice(&0x310u64.to_le_bytes());
        image[0x248..0x250].copy_from_slice(&0x320u64.to_le_bytes());
        image[0x250..0x258].copy_from_slice(&(1u64 << 63 | 7).to_le_bytes());

        // IMAGE_IMPORT_BY_NAME entries: hint (2 bytes) then the name.
        image[0x310..0x312].copy_from_slice(&0u16.to_le_bytes());
        image[0x312..0x312 + 6].copy_from_slice(b"Sleep\0");
        image[0x320..0x322].copy_from_slice(&0u16.to_le_bytes());
        image[0x322..0x322 + 7].copy_from_slice(b"malloc\0");

        image
    }

    #[test]
    fn finds_iat_slots_by_import_name() {
        let image = test_image();
        assert_eq!(iat_slots(&image, BASE, "Sleep"), vec![BASE + 0x280]);
        assert_eq!(iat_slots(&image, BASE, "malloc"), vec![BASE + 0x288]);
        assert_eq!(iat_slots(&image, BASE, "VirtualAlloc"), Vec::<usize>::new());
    }

    #[test]
    fn rejects_bad_headers_without_panicking() {
        assert_eq!(iat_slots(&[], BASE, "Sleep"), Vec::<usize>::new());
        assert_eq!(iat_slots(&[0u8; 64], BASE, "Sleep"), Vec::<usize>::new());

        let mut image = test_image();
        image[0..2].fill(0);
        assert_eq!(iat_slots(&image, BASE, "Sleep"), Vec::<usize>::new());
    }

    #[test]
    fn decodes_call_targets_in_both_directions() {
        let mut image = vec![0u8; 0x100];
        let base = BASE;
        let site = base + 0x40;
        let call_offset = 5;
        let call_file_offset = 0x40 + call_offset;
        image[call_file_offset] = 0xff;
        image[call_file_offset + 1] = 0x15;

        // Target = next instruction + displacement = site + 11 + disp.
        let mut positive = image.clone();
        positive[call_file_offset + 2..call_file_offset + 6]
            .copy_from_slice(&0x100i32.to_le_bytes());
        assert_eq!(
            call_target(&positive, base, site, call_offset),
            Some(site + 11 + 0x100)
        );

        let negative_disp = -0x200i32;
        let mut negative = image;
        negative[call_file_offset + 2..call_file_offset + 6]
            .copy_from_slice(&negative_disp.to_le_bytes());
        assert_eq!(
            call_target(&negative, base, site, call_offset),
            Some(site + 11 - 0x200)
        );
    }

    #[test]
    fn filters_out_calls_to_other_imports_but_keeps_all_sleep_calls() {
        let mut image = vec![0u8; 0x200];
        let call_offset = 5;
        let sleep_slot = BASE + 0x180;
        let other_slot = BASE + 0x188;

        let fake_site = BASE + 0x20;
        let sleep_site_a = BASE + 0x60;
        let sleep_site_b = BASE + 0xa0;
        for (site, target) in [
            (fake_site, other_slot),
            (sleep_site_a, sleep_slot),
            (sleep_site_b, sleep_slot),
        ] {
            let file_offset = site - BASE + call_offset;
            image[file_offset] = 0xff;
            image[file_offset + 1] = 0x15;
            image[file_offset + 2..file_offset + 6].copy_from_slice(&displacement_bytes(
                site,
                call_offset,
                target,
            ));
        }

        let sites = vec![fake_site, sleep_site_a, sleep_site_b];
        assert_eq!(
            filter_call_sites(&image, BASE, sites, call_offset, &[sleep_slot]),
            vec![sleep_site_a, sleep_site_b]
        );
    }

    fn displacement_bytes(site: usize, call_offset: usize, target: usize) -> [u8; 4] {
        let next = site + call_offset + 6;
        let displacement = if target >= next {
            i32::try_from(target - next).expect("test displacement fits in i32")
        } else {
            -i32::try_from(next - target).expect("test displacement fits in i32")
        };
        displacement.to_le_bytes()
    }

    fn write_sleep_match(image: &mut [u8], site: usize, target: usize) {
        let offset = site - BASE;
        image[offset..offset + 5].copy_from_slice(&[0xb9, 0x0a, 0x00, 0x00, 0x00]);
        image[offset + 5] = 0xff;
        image[offset + 6] = 0x15;
        image[offset + 7..offset + 11].copy_from_slice(&displacement_bytes(site, 5, target));
        image[offset + 11] = 0x48;
    }

    #[test]
    fn import_lookup_and_call_filter_work_together() {
        let mut image = test_image();
        let sleep_slot = iat_slots(&image, BASE, "Sleep")[0];
        let malloc_slot = iat_slots(&image, BASE, "malloc")[0];
        let sleep_site = BASE + 0x400;
        let other_site = BASE + 0x420;
        write_sleep_match(&mut image, sleep_site, sleep_slot);
        write_sleep_match(&mut image, other_site, malloc_slot);

        let sites = vec![sleep_site, other_site];
        assert_eq!(
            filter_call_sites(&image, BASE, sites, 5, &[sleep_slot]),
            vec![sleep_site]
        );
    }

    fn write_jz_sleep_match(image: &mut [u8], site: usize, target: usize) {
        let offset = site - BASE;
        image[offset..offset + 2].copy_from_slice(&[0x74, 0x0b]);
        image[offset + 2..offset + 7].copy_from_slice(&[0xb9, 0x0a, 0x00, 0x00, 0x00]);
        image[offset + 7] = 0xff;
        image[offset + 8] = 0x15;
        image[offset + 9..offset + 13].copy_from_slice(&displacement_bytes(site, 7, target));
        image[offset + 13] = 0x48;
    }

    #[test]
    fn filters_jz_prefixed_sleep_call_at_later_offset() {
        let mut image = test_image();
        let sleep_slot = iat_slots(&image, BASE, "Sleep")[0];
        let malloc_slot = iat_slots(&image, BASE, "malloc")[0];
        let sleep_site = BASE + 0x440;
        let other_site = BASE + 0x460;
        write_jz_sleep_match(&mut image, sleep_site, sleep_slot);
        write_jz_sleep_match(&mut image, other_site, malloc_slot);

        let sites = [sleep_site, other_site];
        assert_eq!(
            filter_call_sites(&image, BASE, sites, 7, &[sleep_slot]),
            vec![sleep_site]
        );
        // The old offset points into the MOV immediate, not the call opcode.
        assert_eq!(
            filter_call_sites(&image, BASE, sites, 5, &[sleep_slot]),
            Vec::<usize>::new()
        );
    }
}
