// SPDX-License-Identifier: GPL-3.0-or-later
use std::io::Write;
use std::path::Path;

/// Returns the channel-dwell CSV path paired with a capture.
pub fn dwell_sidecar_path(capture: &Path) -> std::path::PathBuf {
    let mut path = capture.as_os_str().to_os_string();
    path.push(".dwell.csv");
    path.into()
}

/// Rejects an existing output that names one of the input files.
pub fn check_output_inputs(out_path: &Path, inputs: &[&Path]) -> Result<(), String> {
    if !out_path.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    for input in inputs {
        if !input.try_exists().map_err(|e| e.to_string())? {
            continue;
        }
        if same_file::is_same_file(input, out_path).map_err(|e| e.to_string())? {
            return Err("The input and output refer to the same file.".into());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn unix_o_nofollow() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0o400000
    }
    #[cfg(not(target_os = "linux"))]
    {
        0x0100
    }
}

/// Writes a regular output atomically after checking it against every input.
pub fn write_capture_output<T>(
    out_path: &Path,
    inputs: &[&Path],
    write: impl FnOnce(&std::fs::File) -> Result<T, String>,
) -> Result<T, String> {
    let destination;
    let mut permissions = None;
    let existing = match out_path.symlink_metadata() {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.to_string()),
    };
    let out_path = if existing {
        check_output_inputs(out_path, inputs)?;
        destination = out_path
            .canonicalize()
            .map_err(|e| format!("Cannot resolve output '{}': {e}", out_path.display()))?;
        let metadata = destination.metadata().map_err(|e| e.to_string())?;
        if !metadata.is_file() {
            // Devices and named pipes must keep their identity for streaming consumers.
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(unix_o_nofollow());
            }
            let stream = opts
                .open(&destination)
                .map_err(|e| format!("Failed opening '{}': {e}", out_path.display()))?;
            let opened_meta = stream.metadata().map_err(|e| e.to_string())?;
            if opened_meta.is_file() {
                return Err(format!(
                    "Output '{}' changed from special file to regular file during open.",
                    out_path.display()
                ));
            }
            if let Ok(out_handle) =
                same_file::Handle::from_file(stream.try_clone().map_err(|e| e.to_string())?)
            {
                for input in inputs {
                    if let Ok(in_handle) = same_file::Handle::from_path(input)
                        && in_handle == out_handle
                    {
                        return Err("The input and output refer to the same file.".into());
                    }
                }
            }
            return write(&stream);
        }
        #[cfg(windows)]
        if metadata.permissions().readonly() {
            return Err(format!(
                "Output '{}' is read-only and cannot be replaced.",
                out_path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            permissions = Some(std::fs::Permissions::from_mode(
                metadata.permissions().mode() & 0o777,
            ));
        }
        #[cfg(not(unix))]
        {
            permissions = Some(metadata.permissions());
        }
        &destination
    } else {
        out_path
    };
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| format!("Failed to create output dir: {e}"))?;
    let file = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    let result = write(file.as_file())?;
    if let Some(permissions) = permissions {
        file.as_file()
            .set_permissions(permissions)
            .map_err(|e| e.to_string())?;
    }
    file.as_file().sync_all().map_err(|e| e.to_string())?;
    check_output_inputs(out_path, inputs)?;
    file.persist(out_path)
        .map_err(|e| format!("Failed replacing '{}': {e}", out_path.display()))?;
    Ok(result)
}

/// Saves a text report while protecting its inputs.
pub fn write_output_file(path: &Path, body: &str, inputs: &[&Path]) -> Result<(), String> {
    write_capture_output(path, inputs, |mut file| {
        file.write_all(body.as_bytes())
            .map_err(|e| format!("Failed writing '{}': {e}", path.display()))
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn output_keeps_target_permissions_and_rejects_dangling_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("report");
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();

        assert!(write_output_file(&link, "new report", &[]).is_err());
        assert!(link.is_symlink());
        assert!(!target.exists());

        std::fs::write(&target, "old report").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_output_file(&link, "new report", &[]).unwrap();
        assert!(link.is_symlink());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new report");
        assert_eq!(
            target.metadata().unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[test]
    fn output_strips_unix_special_mode_bits_and_rejects_symlink_to_input() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("sticky_target");
        std::fs::write(&target, "old").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o1640)).unwrap();
        write_output_file(&target, "new", &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");
        assert_eq!(
            target.metadata().unwrap().permissions().mode() & 0o7777,
            0o640
        );

        let input = dir.path().join("input.pcapng");
        let link = dir.path().join("alias_link");
        std::fs::write(&input, "capture-bytes").unwrap();
        symlink(&input, &link).unwrap();
        let err = write_output_file(&link, "overwrite", &[input.as_path()]).unwrap_err();
        assert!(err.contains("same file"), "unexpected error: {err}");
        assert_eq!(std::fs::read_to_string(&input).unwrap(), "capture-bytes");
    }
}
