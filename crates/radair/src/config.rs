// SPDX-License-Identifier: GPL-3.0-or-later
//! Persistent user settings (`config.toml`): recent traces, saved remote sensors,
//! RF policy profile, and authorized AP allowlists.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use wifi_core::{ObservationPolicy, RfPolicyProfile};
use wifi_oui::toml;

const MAX_RECENT_FILES: usize = 10;
const MAX_SAVED_SENSORS: usize = 10;

/// User-persisted RadAir desktop preferences loaded from `config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RadAirConfig {
    pub policy_profile: String,
    pub recent_files: Vec<String>,
    pub saved_remote_sensors: Vec<String>,
    /// SSID -> list of authorized BSSID or OUI prefixes (e.g. `["00:40:96", "AA:BB:CC:11:22:33"]`).
    pub authorized_aps: BTreeMap<String, Vec<String>>,
    pub oui_override_path: Option<String>,
    /// Enable inline English metric explanations and banners in the GUI.
    pub explain_mode: bool,
    /// Set when an existing `config.toml` failed to read or parse so toggling UI options does
    /// not overwrite the user's broken file.
    #[serde(skip)]
    pub loaded_from_corrupt: bool,
}

impl Default for RadAirConfig {
    fn default() -> Self {
        Self {
            policy_profile: RfPolicyProfile::Default.slug().to_owned(),
            recent_files: Vec::new(),
            saved_remote_sensors: Vec::new(),
            authorized_aps: BTreeMap::new(),
            oui_override_path: None,
            explain_mode: false,
            loaded_from_corrupt: false,
        }
    }
}

impl RadAirConfig {
    /// Resolves the OS-standard `config.toml` path without external crates.
    pub fn default_config_path() -> Option<PathBuf> {
        #[cfg(windows)]
        {
            std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .map(|dir| dir.join("RadAir").join("config.toml"))
        }
        #[cfg(not(windows))]
        {
            if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
                && !xdg.is_empty()
            {
                return Some(PathBuf::from(xdg).join("radair").join("config.toml"));
            }
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .map(|home| home.join(".config").join("radair").join("config.toml"))
        }
    }

    /// Default per-user directory for rotating `.pcapng` ring captures.
    pub fn default_ring_dir() -> PathBuf {
        #[cfg(windows)]
        {
            if let Some(dir) = std::env::var_os("LOCALAPPDATA")
                .or_else(|| std::env::var_os("APPDATA"))
                .filter(|v| !v.is_empty())
            {
                return PathBuf::from(dir).join("RadAir").join("ring_captures");
            }
            if let Ok(dir) = tempfile::Builder::new().prefix("radair-ring-").tempdir() {
                return dir.keep();
            }
            std::env::temp_dir().join("radair-ring-fallback")
        }
        #[cfg(not(windows))]
        {
            if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
                && !xdg.is_empty()
            {
                return PathBuf::from(xdg).join("radair").join("ring_captures");
            }
            if let Some(home) = std::env::var_os("HOME")
                && !home.is_empty()
            {
                return PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("radair")
                    .join("ring_captures");
            }
            if let Ok(dir) = tempfile::Builder::new().prefix("radair-ring-").tempdir() {
                return dir.keep();
            }
            std::env::temp_dir().join("radair-ring-fallback")
        }
    }

    /// Loads config from `path`, returning an optional user-facing warning if an existing file
    /// could not be read or parsed.
    pub fn load_from_path_with_warning(path: &Path) -> (Self, Option<String>) {
        const MAX_CONFIG_BYTES: u64 = 1_048_576;
        let meta = match path.symlink_metadata() {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return (Self::default(), None);
            }
            Err(err) => {
                let cfg = Self {
                    loaded_from_corrupt: true,
                    ..Self::default()
                };
                let msg = format!(
                    "Could not inspect config {} ({err}); using defaults without overwriting existing file.",
                    path.display()
                );
                return (cfg, Some(msg));
            }
        };
        if meta.file_type().is_symlink() {
            match path.metadata() {
                Ok(target_meta) if !target_meta.is_file() => {
                    let cfg = Self {
                        loaded_from_corrupt: true,
                        ..Self::default()
                    };
                    let msg = format!(
                        "Config symlink {} does not point to a regular file; using defaults without overwriting.",
                        path.display()
                    );
                    return (cfg, Some(msg));
                }
                Err(err) => {
                    let cfg = Self {
                        loaded_from_corrupt: true,
                        ..Self::default()
                    };
                    let msg = format!(
                        "Config symlink {} is unreadable or dangling ({err}); using defaults without overwriting.",
                        path.display()
                    );
                    return (cfg, Some(msg));
                }
                Ok(_) => {}
            }
        } else if !meta.is_file() {
            let cfg = Self {
                loaded_from_corrupt: true,
                ..Self::default()
            };
            let msg = format!(
                "Config path {} is not a regular file; using defaults without overwriting.",
                path.display()
            );
            return (cfg, Some(msg));
        }

        let mut raw = String::new();
        let read_res = (|| -> std::io::Result<()> {
            use std::io::Read;
            let file = std::fs::File::open(path)?;
            let mut limited = file.take(MAX_CONFIG_BYTES + 1);
            limited.read_to_string(&mut raw)?;
            if raw.len() as u64 > MAX_CONFIG_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "config exceeds 1 MiB limit",
                ));
            }
            Ok(())
        })();
        if let Err(err) = read_res {
            let cfg = Self {
                loaded_from_corrupt: true,
                ..Self::default()
            };
            let msg = format!(
                "Could not read config {} ({err}); using defaults without overwriting existing file.",
                path.display()
            );
            return (cfg, Some(msg));
        }
        match toml::from_str::<Self>(&raw) {
            Ok(mut cfg) => {
                Self::dedup_recent_files_in(&mut cfg.recent_files);
                cfg.recent_files.truncate(MAX_RECENT_FILES);
                cfg.saved_remote_sensors.truncate(MAX_SAVED_SENSORS);
                (cfg, None)
            }
            Err(err) => {
                let cfg = Self {
                    loaded_from_corrupt: true,
                    ..Self::default()
                };
                let msg = format!(
                    "Invalid TOML in {} ({err}); using defaults without overwriting existing file.",
                    path.display()
                );
                (cfg, Some(msg))
            }
        }
    }

    /// Loads config from the OS default path (`config.toml`), isolated during unit tests.
    pub fn load_default_with_warning() -> (Self, Option<String>) {
        if cfg!(test) {
            return (Self::default(), None);
        }
        Self::default_config_path()
            .as_deref()
            .map(Self::load_from_path_with_warning)
            .unwrap_or_default()
    }

    /// Saves config to `path`, creating parent directories as needed via atomic temp-write/rename
    /// with restrictive `0700`/`0600` Unix permissions to protect saved credentials.
    pub fn save_to_path(&self, path: &Path) -> std::io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        #[cfg(unix)]
        let existed = parent.exists();
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        if !existed {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        let body = toml::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.toml");
        let mut tmp = tempfile::Builder::new()
            .prefix(&format!(".{fname}.tmp."))
            .tempfile_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        {
            use std::io::Write;
            tmp.as_file_mut().write_all(body.as_bytes())?;
            tmp.as_file_mut().flush()?;
            tmp.as_file().sync_all()?;
        }
        tmp.persist(path).map_err(|e| e.error)?;
        Ok(())
    }

    /// Saves config to `path` unless the loaded file was unreadable or corrupt (`Ok(false)`).
    pub fn save_to_path_if_safe(&self, path: &Path) -> std::io::Result<bool> {
        if self.loaded_from_corrupt {
            return Ok(false);
        }
        self.save_to_path(path).map(|()| true)
    }

    /// Best-effort save to the OS default config path (ignores filesystem permission errors and
    /// skips writing when an existing file failed to parse).
    pub fn save_default_best_effort(&self) {
        if cfg!(test) {
            return;
        }
        if let Some(path) = Self::default_config_path()
            && let Err(err) = self.save_to_path_if_safe(&path)
        {
            eprintln!("Warning: could not save config {}: {err}", path.display());
        }
    }

    pub fn rf_profile(&self) -> RfPolicyProfile {
        RfPolicyProfile::from_slug(&self.policy_profile)
    }

    pub fn set_rf_profile(&mut self, profile: RfPolicyProfile) {
        self.policy_profile = profile.slug().to_owned();
    }

    pub fn to_observation_policy(&self) -> ObservationPolicy {
        let mut policy = ObservationPolicy::from_profile(self.rf_profile());
        policy.authorized_aps = self.authorized_aps.clone();
        policy
    }

    fn normalize_recent_key(path_str: &str) -> String {
        let trimmed = path_str.trim();
        let norm = std::fs::canonicalize(trimmed)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| trimmed.to_owned());
        #[cfg(windows)]
        {
            norm.to_ascii_lowercase()
        }
        #[cfg(not(windows))]
        {
            norm
        }
    }

    fn dedup_recent_files_in(list: &mut Vec<String>) {
        let mut seen = std::collections::BTreeSet::new();
        list.retain(|item| {
            let trimmed = item.trim();
            !trimmed.is_empty() && seen.insert(Self::normalize_recent_key(trimmed))
        });
    }

    pub fn record_recent_file(&mut self, path_str: &str) {
        let trimmed = path_str.trim();
        if trimmed.is_empty() {
            return;
        }
        let target_key = Self::normalize_recent_key(trimmed);
        self.recent_files
            .retain(|p| Self::normalize_recent_key(p) != target_key);
        self.recent_files.insert(0, trimmed.to_owned());
        self.recent_files.truncate(MAX_RECENT_FILES);
    }

    pub fn record_remote_sensor(&mut self, uri: &str) {
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            return;
        }
        self.saved_remote_sensors.retain(|u| u != trimmed);
        self.saved_remote_sensors.insert(0, trimmed.to_owned());
        self.saved_remote_sensors.truncate(MAX_SAVED_SENSORS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrips_toml_and_falls_back_cleanly_on_corrupt_file() {
        let tmp =
            std::env::temp_dir().join(format!("radair_config_test_{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&tmp);

        // Missing file -> default
        let (def, def_warn) = RadAirConfig::load_from_path_with_warning(&tmp);
        assert!(def_warn.is_none());
        assert_eq!(def.rf_profile(), RfPolicyProfile::Default);

        // Save + load roundtrip
        let mut cfg = RadAirConfig::default();
        cfg.set_rf_profile(RfPolicyProfile::EnterpriseHighDensity);
        cfg.record_recent_file("/tmp/trace1.pcapng");
        cfg.record_remote_sensor("ssh://root@10.0.0.5/wlan0@36");
        cfg.authorized_aps
            .insert("Corp-WiFi".into(), vec!["00:40:96".into()]);
        cfg.save_to_path(&tmp).expect("write config.toml");

        let (loaded, load_warn) = RadAirConfig::load_from_path_with_warning(&tmp);
        assert!(load_warn.is_none());
        assert_eq!(loaded.rf_profile(), RfPolicyProfile::EnterpriseHighDensity);
        assert_eq!(loaded.recent_files, vec!["/tmp/trace1.pcapng"]);
        assert_eq!(
            loaded.saved_remote_sensors,
            vec!["ssh://root@10.0.0.5/wlan0@36"]
        );
        let policy = loaded.to_observation_policy();
        assert_eq!(
            policy.check_authorized_bssid(
                "Corp-WiFi",
                wifi_core::MacAddr([0x00, 0x40, 0x96, 0x01, 0x02, 0x03])
            ),
            Some(true)
        );
        assert_eq!(
            policy.check_authorized_bssid(
                "Corp-WiFi",
                wifi_core::MacAddr([0xDE, 0xAD, 0xBE, 0x01, 0x02, 0x03])
            ),
            Some(false)
        );

        // Corrupt TOML -> graceful default fallback with warning and overwrite protection
        let broken_toml = "[[not valid toml = = =";
        std::fs::write(&tmp, broken_toml).unwrap();
        let (fallback, warning) = RadAirConfig::load_from_path_with_warning(&tmp);
        assert_eq!(fallback.rf_profile(), RfPolicyProfile::Default);
        assert!(fallback.loaded_from_corrupt);
        assert!(
            warning
                .as_deref()
                .is_some_and(|w| w.contains("Invalid TOML"))
        );
        assert!(
            !fallback
                .save_to_path_if_safe(&tmp)
                .expect("skip corrupt save")
        );
        assert_eq!(std::fs::read_to_string(&tmp).unwrap(), broken_toml);

        let _ = std::fs::remove_file(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn config_save_sets_restrictive_unix_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("radair_cfg_perm_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let nested = dir.join("radair");
        let file = nested.join("config.toml");
        let cfg = RadAirConfig::default();
        cfg.save_to_path(&file).expect("save config");

        let dir_mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn config_dangling_symlink_does_not_overwrite_or_delete_link() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("missing_config.toml");
        let link = dir.path().join("config.toml");
        symlink(&target, &link).unwrap();

        let (cfg, warn) = RadAirConfig::load_from_path_with_warning(&link);
        assert!(cfg.loaded_from_corrupt);
        assert!(warn.is_some());
        assert!(!cfg.save_to_path_if_safe(&link).unwrap());
        assert!(link.is_symlink());
        assert!(!target.exists());
    }

    #[test]
    fn config_rejects_oversized_file_and_truncates_lists() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big.toml");
        let padding = "# ".to_owned() + &"a".repeat(1_050_000);
        std::fs::write(&big, padding).unwrap();
        let (cfg, warn) = RadAirConfig::load_from_path_with_warning(&big);
        assert!(cfg.loaded_from_corrupt);
        assert!(warn.is_some());

        let many = dir.path().join("many.toml");
        let files: Vec<String> = (0..25).map(|i| format!("\"/tmp/f{i}.pcapng\"")).collect();
        std::fs::write(&many, format!("recent_files = [{}]\n", files.join(", "))).unwrap();
        let (loaded, warn2) = RadAirConfig::load_from_path_with_warning(&many);
        assert!(warn2.is_none());
        assert_eq!(loaded.recent_files.len(), MAX_RECENT_FILES);
    }
}
