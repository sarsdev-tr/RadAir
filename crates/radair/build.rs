// SPDX-License-Identifier: GPL-3.0-or-later
//! Build script for `radair`: embeds `assets/radair.ico` into a Win32 `.res` file when
//! targeting `windows-msvc` so Windows Explorer, Alt-Tab, and UAC prompts display the icon.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn push_res_header(
    buf: &mut Vec<u8>,
    data_size: u32,
    res_type: u16,
    res_name: u16,
    mem_flags: u16,
    lang_id: u16,
) {
    buf.extend_from_slice(&data_size.to_le_bytes());
    buf.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_type.to_le_bytes());
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_name.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    buf.extend_from_slice(&mem_flags.to_le_bytes());
    buf.extend_from_slice(&lang_id.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // Version
    buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
}

fn align_4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn build_win32_icon_res(ico: &[u8]) -> Result<Vec<u8>, String> {
    if ico.len() < 6 {
        return Err("radair.ico is truncated (< 6 bytes)".into());
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let ico_type = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]);
    if reserved != 0 || ico_type != 1 || count == 0 {
        return Err("radair.ico has invalid ICONDIR header".into());
    }
    let dir_end = 6usize + usize::from(count) * 16;
    if ico.len() < dir_end {
        return Err("radair.ico directory table is truncated".into());
    }

    const RT_ICON: u16 = 3;
    const RT_GROUP_ICON: u16 = 14;
    const MEM_FLAGS: u16 = 0x1030; // MOVEABLE | PURE | DISCARDABLE
    const LANG_EN_US: u16 = 0x0409;

    let mut res = Vec::with_capacity(ico.len() + 512);
    // Initial empty 32-byte Win32 .res signature header.
    push_res_header(&mut res, 0, 0, 0, 0, 0);

    let mut group_payload = Vec::with_capacity(6 + usize::from(count) * 14);
    group_payload.extend_from_slice(&ico[..6]);

    for idx in 0..usize::from(count) {
        let entry_off = 6 + idx * 16;
        let bytes_in_res = u32::from_le_bytes(
            ico[entry_off + 8..entry_off + 12]
                .try_into()
                .map_err(|_| "bad icon entry size")?,
        );
        let img_offset = u32::from_le_bytes(
            ico[entry_off + 12..entry_off + 16]
                .try_into()
                .map_err(|_| "bad icon image offset")?,
        );
        let start = usize::try_from(img_offset).map_err(|_| "icon offset overflow")?;
        let len = usize::try_from(bytes_in_res).map_err(|_| "icon length overflow")?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| String::from("icon bounds overflow"))?;
        if end > ico.len() {
            return Err("radair.ico image payload exceeds file size".into());
        }

        let icon_id = u16::try_from(idx + 1).map_err(|_| "too many icon entries")?;
        push_res_header(
            &mut res,
            bytes_in_res,
            RT_ICON,
            icon_id,
            MEM_FLAGS,
            LANG_EN_US,
        );
        res.extend_from_slice(&ico[start..end]);
        align_4(&mut res);

        group_payload.extend_from_slice(&ico[entry_off..entry_off + 12]);
        group_payload.extend_from_slice(&icon_id.to_le_bytes());
    }

    let group_len = u32::try_from(group_payload.len()).map_err(|_| "group icon too large")?;
    push_res_header(&mut res, group_len, RT_GROUP_ICON, 1, MEM_FLAGS, LANG_EN_US);
    res.extend_from_slice(&group_payload);
    align_4(&mut res);

    Ok(res)
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../assets/radair.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| String::from("."));
    let ico_path = Path::new(&manifest_dir).join("../../assets/radair.ico");
    let ico = fs::read(&ico_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", ico_path.display()));
    let res_bytes = build_win32_icon_res(&ico)
        .unwrap_or_else(|e| panic!("failed to build Windows icon resource: {e}"));

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set by Cargo"));
    let res_path = out_dir.join("radair_icon.res");
    fs::write(&res_path, res_bytes)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", res_path.display()));

    println!("cargo:rustc-link-arg-bin=radair={}", res_path.display());
}
