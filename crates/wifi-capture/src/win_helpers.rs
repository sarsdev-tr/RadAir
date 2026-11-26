// SPDX-License-Identifier: GPL-3.0-or-later
//! Cross-platform testable Windows path and command-line helpers.

use std::path::Path;

#[cfg(windows)]
pub(crate) fn windows_system32_dir() -> String {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = [0u16; 320];
    // SAFETY: `buf` is a writable UTF-16 buffer of `buf.len()` code units.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len > 0 && len < buf.len() {
        String::from_utf16_lossy(&buf[..len])
    } else {
        r"C:\Windows\System32".to_owned()
    }
}

/// Verifies that both `wpcap.dll` and `Packet.dll` are paired in either
/// `<sys32>\Npcap` or `<sys32>`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn npcap_dll_present_in_sys32(sys32: &Path) -> bool {
    let npcap = sys32.join("Npcap");
    let in_npcap = npcap.join("wpcap.dll").is_file() && npcap.join("Packet.dll").is_file();
    let in_sys32 = sys32.join("wpcap.dll").is_file() && sys32.join("Packet.dll").is_file();
    in_npcap || in_sys32
}

/// Verifies that both `wpcap.dll` and `Packet.dll` are paired in either
/// `<system_root>\System32\Npcap` or `<system_root>\System32`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn npcap_dll_present_in_root(system_root: &Path) -> bool {
    npcap_dll_present_in_sys32(&system_root.join("System32"))
}

/// Escapes a single CLI argument using Windows `CommandLineToArgvW` / MSVC CRT quoting rules.
pub(crate) fn quote_windows_cli_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'))
    {
        return arg.to_owned();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;

    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }

    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Joins CLI arguments for `ShellExecuteW` `lpParameters` using Windows `CommandLineToArgvW` rules.
pub(crate) fn join_windows_cli_args<I, S>(args: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter()
        .map(|a| quote_windows_cli_arg(a.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "radair_win_helpers_{label}_{}_{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    /// Reference `CommandLineToArgvW` / MSVC CRT parser for argument-list roundtrip verification.
    fn parse_windows_argv_like(cmd: &str) -> Vec<String> {
        let chars: Vec<char> = cmd.chars().collect();
        let mut i = 0usize;
        let mut args = Vec::new();

        while i < chars.len() {
            while i < chars.len() && matches!(chars[i], ' ' | '\t') {
                i += 1;
            }
            if i >= chars.len() {
                break;
            }

            let mut arg = String::new();
            let mut in_quotes = false;
            loop {
                if i >= chars.len() {
                    break;
                }
                let ch = chars[i];
                if !in_quotes && matches!(ch, ' ' | '\t') {
                    break;
                }
                if ch == '\\' {
                    let mut bs = 0usize;
                    while i < chars.len() && chars[i] == '\\' {
                        bs += 1;
                        i += 1;
                    }
                    if i < chars.len() && chars[i] == '"' {
                        for _ in 0..(bs / 2) {
                            arg.push('\\');
                        }
                        if bs % 2 == 1 {
                            arg.push('"');
                        } else if in_quotes && i + 1 < chars.len() && chars[i + 1] == '"' {
                            arg.push('"');
                            i += 1;
                        } else {
                            in_quotes = !in_quotes;
                        }
                        i += 1;
                    } else {
                        for _ in 0..bs {
                            arg.push('\\');
                        }
                    }
                } else if ch == '"' {
                    if in_quotes && i + 1 < chars.len() && chars[i + 1] == '"' {
                        arg.push('"');
                        i += 2;
                    } else {
                        in_quotes = !in_quotes;
                        i += 1;
                    }
                } else {
                    arg.push(ch);
                    i += 1;
                }
            }
            args.push(arg);
        }

        args
    }

    #[test]
    fn npcap_dll_present_in_root_requires_paired_wpcap_and_packet_dll() {
        let root = unique_temp_dir("npcap_pair");
        let sys32 = root.join("System32");
        let npcap = sys32.join("Npcap");
        std::fs::create_dir_all(&npcap).expect("create Npcap dir");

        // Empty root -> false
        assert!(!npcap_dll_present_in_root(&root));

        // Only Npcap\wpcap.dll -> false
        std::fs::write(npcap.join("wpcap.dll"), b"dll").unwrap();
        assert!(!npcap_dll_present_in_root(&root));

        // Mismatched dirs (Npcap\wpcap.dll + System32\Packet.dll) -> false
        std::fs::write(sys32.join("Packet.dll"), b"dll").unwrap();
        assert!(!npcap_dll_present_in_root(&root));

        // Paired in Npcap -> true
        std::fs::write(npcap.join("Packet.dll"), b"dll").unwrap();
        assert!(npcap_dll_present_in_root(&root));

        // Remove Npcap\wpcap.dll so only System32\Packet.dll remains -> false
        std::fs::remove_file(npcap.join("wpcap.dll")).unwrap();
        assert!(!npcap_dll_present_in_root(&root));

        // Paired in System32 -> true
        std::fs::write(sys32.join("wpcap.dll"), b"dll").unwrap();
        assert!(npcap_dll_present_in_root(&root));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn quote_and_join_windows_cli_args_roundtrip_edge_cases() {
        assert_eq!(join_windows_cli_args::<[&str; 0], &str>([]), "");
        assert_eq!(quote_windows_cli_arg(""), r#""""#);
        assert_eq!(quote_windows_cli_arg("--sample"), "--sample");
        assert_eq!(
            quote_windows_cli_arg(r"C:\traces\capture.pcapng"),
            r"C:\traces\capture.pcapng"
        );
        assert_eq!(
            quote_windows_cli_arg(r"C:\Program Files\RadAir\trace 1.pcapng"),
            r#""C:\Program Files\RadAir\trace 1.pcapng""#
        );
        assert_eq!(
            quote_windows_cli_arg(r"C:\dir with space\"),
            r#""C:\dir with space\\""#
        );
        assert_eq!(quote_windows_cli_arg(r#"a\"b"#), r#""a\\\"b""#);

        let cases: Vec<Vec<&str>> = vec![
            vec![],
            vec![""],
            vec!["--sample"],
            vec![r"C:\Program Files\RadAir\trace 1.pcapng", "--sample"],
            vec![r"C:\dir with space\", "other"],
            vec![r#"a\"b"#, r#"a\\b"#, "tab\there", "line\nbreak", "cr\rhere"],
            vec![r"\\server\share\my trace.pcapng", r#"quote"only"#, r"\\"],
        ];

        for args in cases {
            let joined = join_windows_cli_args(&args);
            let parsed = parse_windows_argv_like(&joined);
            assert_eq!(parsed, args, "roundtrip mismatch for joined={joined:?}");
        }
    }
}
