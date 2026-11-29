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
            let stream = std::fs::OpenOptions::new()
                .write(true)
                .open(&destination)
                .map_err(|e| format!("Failed opening '{}': {e}", out_path.display()))?;
            return write(&stream);
        }
        permissions = Some(metadata.permissions());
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
}
