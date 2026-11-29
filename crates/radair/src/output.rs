// SPDX-License-Identifier: GPL-3.0-or-later
use std::io::Write;
use std::path::Path;

pub(crate) fn write_capture_output(
    out_path: &Path,
    inputs: &[&Path],
    write: impl FnOnce(&std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    let destination;
    let out_path = if out_path.try_exists().map_err(|e| e.to_string())? {
        for input in inputs {
            if *input == Path::new("--sample") && !input.exists() {
                continue;
            }
            if same_file::is_same_file(input, out_path).map_err(|e| e.to_string())? {
                return Err("The input and output refer to the same file.".into());
            }
        }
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
    write(file.as_file())?;
    file.persist(out_path)
        .map_err(|e| format!("Failed replacing '{}': {e}", out_path.display()))?;
    Ok(())
}

pub(crate) fn write_output_file(path: &Path, body: &str, inputs: &[&Path]) -> Result<(), String> {
    write_capture_output(path, inputs, |mut file| {
        file.write_all(body.as_bytes())
            .map_err(|e| format!("Failed writing '{}': {e}", path.display()))
    })
}
