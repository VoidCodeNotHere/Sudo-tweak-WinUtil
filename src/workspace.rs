use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use sysinfo::System;

pub const BACKUP_SCHEMA_VERSION: u32 = 1;

#[cfg(windows)]
const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
#[cfg(windows)]
const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

#[cfg(windows)]
unsafe extern "system" {
    fn MoveFileExW(lp_existing_file_name: *const u16, lp_new_file_name: *const u16, dw_flags: u32) -> i32;
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceBackup {
    pub start: u32,
    pub delayed: u32,
    #[serde(default)]
    pub was_running: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegBackup {
    pub hive: String,
    pub path: String,
    pub name: String,
    pub existed: bool,
    pub val_type: String,
    pub dword_val: Option<u32>,
    pub sz_val: Option<String>,
    #[serde(default)]
    pub applied_val_type: Option<String>,
    #[serde(default)]
    pub applied_bytes_hex: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupStore {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceBackup>,
    #[serde(default)]
    pub registry: BTreeMap<String, RegBackup>,
}

impl Default for BackupStore {
    fn default() -> Self {
        Self {
            schema_version: BACKUP_SCHEMA_VERSION,
            services: BTreeMap::new(),
            registry: BTreeMap::new(),
        }
    }
}

impl BackupStore {
    pub fn record_service_with_state_if_absent(
        &mut self,
        name: &str,
        start: u32,
        delayed: u32,
        was_running: Option<bool>,
    ) {
        self.services.entry(name.to_string()).or_insert(ServiceBackup {
            start,
            delayed,
            was_running,
        });
    }

    pub fn record_registry_if_absent(&mut self, key: String, entry: RegBackup) {
        self.registry.entry(key).or_insert(entry);
    }

    pub fn record_registry_applied(
        &mut self,
        key: &str,
        applied_val_type: String,
        applied_bytes_hex: String,
    ) {
        if let Some(entry) = self.registry.get_mut(key) {
            entry.applied_val_type = Some(applied_val_type);
            entry.applied_bytes_hex = Some(applied_bytes_hex);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackupLoadStatus {
    Missing,
    Valid,
    Corrupt(String),
    Unreadable(String),
    UnsupportedVersion(u32),
    RecoveryRequired(String),
}

impl BackupLoadStatus {
    pub fn is_safe_to_mutate(&self) -> bool {
        matches!(self, Self::Missing | Self::Valid)
    }

    pub fn warning_message(&self) -> Option<String> {
        match self {
            Self::Missing | Self::Valid => None,
            Self::Corrupt(err) => Some(format!(
                "Backup file is corrupt ({}). Mutating operations are blocked to protect rollback state.",
                err
            )),
            Self::Unreadable(err) => Some(format!(
                "Backup file cannot be read ({}). Mutating operations are blocked to protect rollback state.",
                err
            )),
            Self::UnsupportedVersion(v) => Some(format!(
                "Backup schema version {} is newer than supported version {}. Mutating operations are blocked.",
                v, BACKUP_SCHEMA_VERSION
            )),
            Self::RecoveryRequired(detail) => Some(format!(
                "An interrupted operation requires review before new changes: {}",
                detail
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct BackupLoadResult {
    pub store: BackupStore,
    pub status: BackupLoadStatus,
    pub path: PathBuf,
    pub quarantined_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum JournalState {
    Pending,
    InProgress,
    PartiallyApplied,
    Completed,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecoveryJournal {
    pub operation: String,
    pub target: String,
    pub state: JournalState,
    pub updated_at: String,
    #[serde(default)]
    pub detail: String,
}

pub struct AuditEntry {
    pub status: String,
    pub category: String,
    pub target: String,
    pub detail: String,
}

pub struct AuditSession {
    action: String,
    started_at: String,
    ram_before_mb: f64,
    ram_total_mb: f64,
    entries: Vec<AuditEntry>,
}

pub fn desktop_dir() -> PathBuf {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(&profile);
        let direct = base.join("Desktop");
        if direct.is_dir() {
            return direct;
        }
        let onedrive = base.join("OneDrive").join("Desktop");
        if onedrive.is_dir() {
            return onedrive;
        }
        return direct;
    }
    PathBuf::from(".")
}

pub fn legacy_data_dir() -> PathBuf {
    desktop_dir().join(".sdtwks_01")
}

pub fn data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let trimmed = local.trim();
        if !trimmed.is_empty() {
            let dir = PathBuf::from(trimmed).join("sudo_tweak");
            return dir;
        }
    }
    legacy_data_dir()
}

pub fn ensure_data_dir() -> Result<PathBuf, String> {
    let dir = data_dir();
    fs::create_dir_all(&dir)
        .map_err(|e| format!("Failed to create data dir '{}': {}", dir.display(), e))?;
    Ok(dir)
}

pub fn backup_file_path() -> PathBuf {
    data_dir().join("sudo_tweak_backup.json")
}

pub fn legacy_backup_file_path() -> PathBuf {
    legacy_data_dir().join("sudo_tweak_backup.json")
}

pub fn recovery_journal_path() -> PathBuf {
    data_dir().join("recovery_journal.json")
}

pub fn audit_log_path() -> PathBuf {
    data_dir().join("audit_log.txt")
}

pub fn benchmark_report_path() -> PathBuf {
    data_dir().join("benchmark_report.txt")
}

pub fn win_update_snapshot_path() -> PathBuf {
    data_dir().join("windows_update_snapshot.json")
}

#[cfg(windows)]
fn to_wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn replace_file_atomic(tmp_path: &Path, target_path: &Path) -> Result<(), String> {
    let src_w = to_wide_null(tmp_path.as_os_str());
    let dst_w = to_wide_null(target_path.as_os_str());
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(tmp_path);
        return Err(format!(
            "Atomic replace '{}' -> '{}' failed: {}",
            tmp_path.display(),
            target_path.display(),
            err
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn replace_file_atomic(tmp_path: &Path, target_path: &Path) -> Result<(), String> {
    fs::rename(tmp_path, target_path).map_err(|e| {
        let _ = fs::remove_file(tmp_path);
        format!(
            "Atomic rename '{}' -> '{}' failed: {}",
            tmp_path.display(),
            target_path.display(),
            e
        )
    })
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("Target path '{}' has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed to create parent dir '{}': {}", parent.display(), e))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("data");
    let pid = std::process::id();
    let stamp = Local::now().timestamp_nanos_opt().unwrap_or(0);
    let tmp_path = parent.join(format!("{}.tmp.{}.{}", file_name, pid, stamp));

    {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("Failed to create temp file '{}': {}", tmp_path.display(), e))?;
        f.write_all(bytes)
            .map_err(|e| format!("Failed to write temp file '{}': {}", tmp_path.display(), e))?;
        f.sync_all()
            .map_err(|e| format!("Failed to flush temp file '{}': {}", tmp_path.display(), e))?;
    }

    if path.is_file() {
        let is_valid_source = match fs::read(path) {
            Ok(existing) if !existing.is_empty() => {
                if path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("json")) {
                    serde_json::from_slice::<serde_json::Value>(&existing).is_ok()
                } else {
                    true
                }
            }
            _ => false,
        };
        if is_valid_source {
            let bak_path = parent.join(format!("{}.bak", file_name));
            if let Err(err) = fs::copy(path, &bak_path) {
                eprintln!("warning: failed to update backup '{}': {}", bak_path.display(), err);
            }
        }
    }

    replace_file_atomic(&tmp_path, path)
}

pub fn write_atomic_str(path: &Path, content: &str) -> Result<(), String> {
    write_atomic(path, content.as_bytes())
}

pub fn quarantine_corrupt_file(path: &Path) -> Option<PathBuf> {
    if !path.is_file() {
        return None;
    }
    let parent = path.parent()?;
    let file_name = path.file_name()?.to_str()?;
    let stamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
    let dest = parent.join(format!("{}.corrupt-{}", file_name, stamp));
    if fs::copy(path, &dest).is_ok() {
        Some(dest)
    } else {
        None
    }
}

pub fn load_recovery_journal() -> Option<Result<RecoveryJournal, String>> {
    let path = recovery_journal_path();
    if !path.is_file() {
        return None;
    }
    let raw = match fs::read_to_string(&path) {
        Ok(r) => r,
        Err(err) => return Some(Err(format!("Unreadable recovery journal: {}", err))),
    };
    Some(serde_json::from_str::<RecoveryJournal>(&raw).map_err(|e| format!("Corrupt recovery journal: {}", e)))
}

pub fn write_recovery_journal(
    operation: &str,
    target: &str,
    state: JournalState,
    detail: &str,
) -> Result<(), String> {
    ensure_data_dir()?;
    let entry = RecoveryJournal {
        operation: operation.to_string(),
        target: target.to_string(),
        state,
        updated_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        detail: detail.to_string(),
    };
    let json = serde_json::to_string_pretty(&entry).map_err(|e| e.to_string())?;
    write_atomic_str(&recovery_journal_path(), &json)
}

pub fn clear_recovery_journal() -> Result<(), String> {
    let path = recovery_journal_path();
    if path.is_file() {
        fs::remove_file(&path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn load_backup_checked() -> BackupLoadResult {
    let path = backup_file_path();

    // If new location has no backup yet, check legacy Desktop\.sdtwks_01 location.
    if !path.is_file() {
        let legacy = legacy_backup_file_path();
        if legacy.is_file() {
            match fs::read_to_string(&legacy) {
                Ok(raw) => match serde_json::from_str::<BackupStore>(&raw) {
                    Ok(mut store) => {
                        if store.schema_version > BACKUP_SCHEMA_VERSION {
                            return BackupLoadResult {
                                store: BackupStore::default(),
                                status: BackupLoadStatus::UnsupportedVersion(store.schema_version),
                                path: legacy,
                                quarantined_path: None,
                            };
                        }
                        store.schema_version = BACKUP_SCHEMA_VERSION;
                        // Best-effort copy into new %LOCALAPPDATA%\sudo_tweak path (never delete legacy).
                        let _ = save_backup(&store);
                        return BackupLoadResult {
                            store,
                            status: BackupLoadStatus::Valid,
                            path,
                            quarantined_path: None,
                        };
                    }
                    Err(err) => {
                        let quarantined = quarantine_corrupt_file(&legacy);
                        return BackupLoadResult {
                            store: BackupStore::default(),
                            status: BackupLoadStatus::Corrupt(err.to_string()),
                            path: legacy,
                            quarantined_path: quarantined,
                        };
                    }
                },
                Err(err) => {
                    return BackupLoadResult {
                        store: BackupStore::default(),
                        status: BackupLoadStatus::Unreadable(err.to_string()),
                        path: legacy,
                        quarantined_path: None,
                    };
                }
            }
        }

        if let Some(jr) = load_recovery_journal() {
            match jr {
                Ok(j) if matches!(j.state, JournalState::InProgress | JournalState::PartiallyApplied) => {
                    return BackupLoadResult {
                        store: BackupStore::default(),
                        status: BackupLoadStatus::RecoveryRequired(format!(
                            "{} ({}) at {}: {}",
                            j.operation, j.target, j.updated_at, j.detail
                        )),
                        path,
                        quarantined_path: None,
                    };
                }
                Err(err) => {
                    return BackupLoadResult {
                        store: BackupStore::default(),
                        status: BackupLoadStatus::RecoveryRequired(err),
                        path,
                        quarantined_path: None,
                    };
                }
                Ok(_) => {}
            }
        }

        return BackupLoadResult {
            store: BackupStore::default(),
            status: BackupLoadStatus::Missing,
            path,
            quarantined_path: None,
        };
    }

    let raw = match fs::read_to_string(&path) {
        Ok(r) => r,
        Err(err) => {
            return BackupLoadResult {
                store: BackupStore::default(),
                status: BackupLoadStatus::Unreadable(err.to_string()),
                path,
                quarantined_path: None,
            };
        }
    };

    let mut store: BackupStore = match serde_json::from_str(&raw) {
        Ok(s) => s,
        Err(err) => {
            let quarantined = quarantine_corrupt_file(&path);
            return BackupLoadResult {
                store: BackupStore::default(),
                status: BackupLoadStatus::Corrupt(err.to_string()),
                path,
                quarantined_path: quarantined,
            };
        }
    };

    if store.schema_version > BACKUP_SCHEMA_VERSION {
        return BackupLoadResult {
            store: BackupStore::default(),
            status: BackupLoadStatus::UnsupportedVersion(store.schema_version),
            path,
            quarantined_path: None,
        };
    }
    if store.schema_version == 0 {
        store.schema_version = BACKUP_SCHEMA_VERSION;
    }

    if let Some(jr) = load_recovery_journal() {
        match jr {
            Ok(j) if matches!(j.state, JournalState::InProgress | JournalState::PartiallyApplied) => {
                return BackupLoadResult {
                    store,
                    status: BackupLoadStatus::RecoveryRequired(format!(
                        "{} ({}) at {}: {}",
                        j.operation, j.target, j.updated_at, j.detail
                    )),
                    path,
                    quarantined_path: None,
                };
            }
            Err(err) => {
                return BackupLoadResult {
                    store,
                    status: BackupLoadStatus::RecoveryRequired(err),
                    path,
                    quarantined_path: None,
                };
            }
            Ok(_) => {}
        }
    }

    BackupLoadResult {
        store,
        status: BackupLoadStatus::Valid,
        path,
        quarantined_path: None,
    }
}

pub fn save_backup(store: &BackupStore) -> Result<(), String> {
    persist_backup_or_err(store)
}

pub fn persist_backup_or_err(store: &BackupStore) -> Result<(), String> {
    let mut normalized = store.clone();
    normalized.schema_version = BACKUP_SCHEMA_VERSION;
    let json = serde_json::to_string_pretty(&normalized).map_err(|e| e.to_string())?;
    write_atomic_str(&backup_file_path(), &json)
}

fn memory_mb() -> (f64, f64) {
    let Ok(mut sys) = System::new() else {
        return (0.0, 0.0);
    };
    sys.refresh_memory();
    let used = sys.used_memory() as f64 / (1024.0 * 1024.0);
    let total = sys.total_memory() as f64 / (1024.0 * 1024.0);
    (used, total)
}

impl AuditSession {
    pub fn start(action: &str) -> Self {
        let (used, total) = memory_mb();
        Self {
            action: action.to_string(),
            started_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            ram_before_mb: used,
            ram_total_mb: total,
            entries: Vec::new(),
        }
    }

    pub fn push(&mut self, status: &str, category: &str, target: &str, detail: &str) {
        self.entries.push(AuditEntry {
            status: status.to_string(),
            category: category.to_string(),
            target: target.to_string(),
            detail: detail.to_string(),
        });
    }

    pub fn finish(self) -> Result<PathBuf, String> {
        let (ram_after, _) = memory_mb();
        let delta = ram_after - self.ram_before_mb;
        let ended_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        ensure_data_dir()?;
        let path = audit_log_path();

        let mut out = String::new();
        out.push_str("================================================================================\n");
        out.push_str(&format!("  sudo tweak | AUDIT REPORT — {}\n", self.action));
        out.push_str(&format!("  Started : {}   |   Finished : {}\n", self.started_at, ended_at));
        out.push_str(&format!(
            "  RAM     : {:.1} MB -> {:.1} MB / {:.0} MB ({:+.1} MB)\n",
            self.ram_before_mb, ram_after, self.ram_total_mb, delta
        ));
        out.push_str("--------------------------------------------------------------------------------\n");

        if self.entries.is_empty() {
            out.push_str("  No changes recorded in this session.\n");
        } else {
            for e in &self.entries {
                out.push_str(&format!(
                    "  [{:<8}] {:<12} | {:<32} | {}\n",
                    e.status, e.category, e.target, e.detail
                ));
            }
        }
        out.push_str("================================================================================\n\n");

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| e.to_string())?;
        file.write_all(out.as_bytes()).map_err(|e| e.to_string())?;

        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_store_deserializes_legacy_schema() {
        let raw = r#"{
            "services": {
                "DiagTrack": { "start": 2, "delayed": 0 }
            },
            "registry": {
                "HKLM\\Test\\Value": {
                    "hive": "HKLM",
                    "path": "Test",
                    "name": "Value",
                    "existed": true,
                    "val_type": "DWORD",
                    "dword_val": 1,
                    "sz_val": null
                }
            }
        }"#;
        let parsed: BackupStore = serde_json::from_str(raw).expect("legacy backup should parse");
        assert_eq!(parsed.schema_version, 0);
        assert_eq!(parsed.services["DiagTrack"].was_running, None);
        assert_eq!(parsed.registry["HKLM\\Test\\Value"].applied_bytes_hex, None);
    }

    #[test]
    fn backup_load_status_gates_mutations() {
        assert!(BackupLoadStatus::Missing.is_safe_to_mutate());
        assert!(BackupLoadStatus::Valid.is_safe_to_mutate());
        assert!(!BackupLoadStatus::Corrupt("bad".into()).is_safe_to_mutate());
        assert!(!BackupLoadStatus::Unreadable("denied".into()).is_safe_to_mutate());
        assert!(!BackupLoadStatus::UnsupportedVersion(99).is_safe_to_mutate());
        assert!(!BackupLoadStatus::RecoveryRequired("mid-op".into()).is_safe_to_mutate());
    }

    #[test]
    fn write_atomic_roundtrip_and_backup() {
        let dir = std::env::temp_dir().join(format!("sudo_tweak_ws_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("state.json");
        write_atomic_str(&target, "{\"v\":1}").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":1}");
        write_atomic_str(&target, "{\"v\":2}").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":2}");
        let bak = dir.join("state.json.bak");
        assert_eq!(fs::read_to_string(&bak).unwrap(), "{\"v\":1}");
        let _ = fs::remove_dir_all(&dir);
    }
}