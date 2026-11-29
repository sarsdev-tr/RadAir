// SPDX-License-Identifier: GPL-3.0-or-later
use std::io::Write;
use std::path::Path;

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
    let out_path = if out_path.try_exists().map_err(|e| e.to_string())? {
        check_output_inputs(out_path, inputs)?;
        destination = out_path.canonicalize().map_err(|e| e.to_string())?;
        if !destination.is_file() {
            // Devices and named pipes must keep their identity for streaming consumers.
            let stream = std::fs::OpenOptions::new()
                .write(true)
                .open(&destination)
                .map_err(|e| format!("Failed opening '{}': {e}", out_path.display()))?;
            return write(&stream);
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
