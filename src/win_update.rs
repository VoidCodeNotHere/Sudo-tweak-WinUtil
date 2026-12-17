use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::extras::run_hidden;
use crate::registry_tweaks::{self, TrackedRegSnapshot};
use crate::services_mgr::{self, StartMode};
use crate::workspace::{
    quarantine_corrupt_file, win_update_snapshot_path, write_atomic_str, AuditSession,
};

const SERVICES_REG_PATH: &str = "SYSTEM\\CurrentControlSet\\Services";
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;

fn default_true() -> bool { true }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceSnapshot {
    pub name: String,
    pub start: u32,
    pub delayed: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskSnapshot {
    pub path: String,
    pub name: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WindowsUpdateSnapshot {
    #[serde(default)]
    pub schema_version: u32,
    pub created_at: String,
    #[serde(default)]
    pub restore_pending: bool,
    #[serde(default = "default_true")]
    pub tasks_query_ok: bool,
    #[serde(default)]
    pub services: BTreeMap<String, ServiceSnapshot>,
    #[serde(default)]
    pub registry: Vec<TrackedRegSnapshot>,
    #[serde(default)]
    pub tasks: Vec<TaskSnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotHealth {
    Missing,
    Valid,
    Corrupt(String),
    Unreadable(String),
    Incomplete(String),
    RestorePending(String),
}

impl SnapshotHealth {
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid | Self::RestorePending(_))
    }

    pub fn label(&self) -> &str {
        match self {
            Self::Missing => "No snapshot found",
            Self::Valid => "Valid",
            Self::Corrupt(_) => "Corrupt JSON",
            Self::Unreadable(_) => "Unreadable",
            Self::Incomplete(_) => "Incomplete snapshot",
            Self::RestorePending(_) => "Restore pending (partial retry)",
        }
    }
}

#[derive(Clone, Debug)]
pub enum DiffKind {
    Service {
        name: String,
        old_start: u32,
        old_delayed: u32,
        new_label: String,
    },
    Registry {
        snapshot: TrackedRegSnapshot,
        current_desc: String,
    },
    Task {
        path: String,
        name: String,
        old_enabled: bool,
        new_enabled: bool,
    },
}

#[derive(Clone, Debug)]
pub struct DiffItem {
    pub category: &'static str,
    pub target: String,
    pub detail: String,
    pub kind: DiffKind,
}

#[derive(Clone, Debug)]
pub struct SnapshotStatus {
    pub found_path: Option<PathBuf>,
    pub created_at: String,
    pub health: SnapshotHealth,
    pub diffs: Vec<DiffItem>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CuratedTask {
    pub full_path: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub enabled: bool,
    pub exists: bool,
    pub query_ok: bool,
}

#[derive(Deserialize)]
struct PsTaskRow {
    #[serde(rename = "Path")]
    path: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "State")]
    state: String,
}

struct CuratedTaskSpec {
    full_path: &'static str,
    name: &'static str,
    description: &'static str,
}

const CURATED_TASKS: &[CuratedTaskSpec] = &[
    CuratedTaskSpec {
        full_path: "\\Microsoft\\Windows\\Application Experience\\Microsoft Compatibility Appraiser",
        name: "Microsoft Compatibility Appraiser",
        description: "Collects program telemetry for Windows compatibility.",
    },
    CuratedTaskSpec {
        full_path: "\\Microsoft\\Windows\\Application Experience\\ProgramDataUpdater",
        name: "ProgramDataUpdater",
        description: "Collects program telemetry information if opted into CEIP.",
    },
    CuratedTaskSpec {
        full_path: "\\Microsoft\\Windows\\Autochk\\Proxy",
        name: "Autochk Proxy",
        description: "Uploads SQM telemetry data on system boot.",
    },
    CuratedTaskSpec {
        full_path: "\\Microsoft\\Windows\\Customer Experience Improvement Program\\Consolidator",
        name: "CEIP Consolidator",
        description: "Aggregates and sends Customer Experience Improvement telemetry.",
    },
    CuratedTaskSpec {
        full_path: "\\Microsoft\\Windows\\Customer Experience Improvement Program\\UsbCeip",
        name: "USB CEIP",
        description: "Collects Universal Serial Bus usage statistics.",
    },
    CuratedTaskSpec {
        full_path: "\\Microsoft\\Windows\\DiskDiagnostic\\Microsoft-Windows-DiskDiagnosticDataCollector",
        name: "Disk Diagnostic Data Collector",
        description: "Reports general disk and system telemetry to Microsoft.",
    },
    CuratedTaskSpec {
        full_path: "\\Microsoft\\Windows\\Maps\\MapsToastTask",
        name: "Maps Toast Task",
        description: "Shows offline maps update notifications.",
    },
    CuratedTaskSpec {
        full_path: "\\Microsoft\\Windows\\Maps\\MapsUpdateTask",
        name: "Maps Update Task",
        description: "Downloads offline map updates in the background.",
    },
    CuratedTaskSpec {
        full_path: "\\Microsoft\\XblGameSave\\XblGameSaveTask",
        name: "Xbox Game Save Task",
        description: "Syncs Xbox Live save game data in the background.",
    },
];

fn is_allowed_task_path(full_path: &str) -> bool {
    if CURATED_TASKS
        .iter()
        .any(|s| s.full_path.eq_ignore_ascii_case(full_path))
    {
        return true;
    }
    // Allow restoring standard Windows tasks only under \Microsoft\
    // and reject path traversal or suspicious characters.
    let norm = full_path.replace('/', "\\");
    norm.starts_with("\\Microsoft\\") && !norm.contains("..") && !norm.contains('"')
}

pub fn load_curated_tasks() -> Vec<CuratedTask> {
    let (query_ok, live) = match query_all_tasks() {
        Ok(list) => (true, list),
        Err(_) => (false, Vec::new()),
    };
    CURATED_TASKS
        .iter()
        .map(|spec| {
            let found = live
                .iter()
                .find(|t| format!("{}{}", t.path, t.name).eq_ignore_ascii_case(spec.full_path));
            let (exists, enabled) = match found {
                Some(t) => (true, t.enabled),
                None => (false, false),
            };
            CuratedTask {
                full_path: spec.full_path,
                name: spec.name,
                description: spec.description,
                enabled,
                exists,
                query_ok,
            }
        })
        .collect()
}

pub fn set_task_enabled(full_path: &str, enable: bool, audit: &mut AuditSession) -> Result<(), String> {
    if !is_allowed_task_path(full_path) {
        let err = format!("Task path '{}' is not allowed", full_path);
        audit.push("SKIP", "TASK", full_path, &err);
        return Err(err);
    }
    let flag = if enable { "/ENABLE" } else { "/DISABLE" };
    match run_hidden("schtasks.exe", &["/Change", "/TN", full_path, flag]) {
        Ok(_) => {
            audit.push(
                "OK",
                "TASK",
                full_path,
                if enable { "Enabled" } else { "Disabled" },
            );
            Ok(())
        }
        Err(err) => {
            audit.push("ERR", "TASK", full_path, &err);
            Err(err)
        }
    }
}

pub fn create_snapshot(audit: &mut AuditSession) -> Result<PathBuf, String> {
    let services = scan_all_services_reg();
    if services.is_empty() {
        let err = "Failed to enumerate services registry; refusing to save an empty snapshot.";
        audit.push("ERR", "WIN_UPDATE", "Create Save File", err);
        return Err(err.to_string());
    }
    let registry = registry_tweaks::snapshot_tracked_entries();
    let (tasks_query_ok, tasks) = match query_all_tasks() {
        Ok(t) => (true, t),
        Err(err) => {
            audit.push(
                "WARN",
                "WIN_UPDATE",
                "Scheduled Tasks",
                &format!("Could not query tasks for snapshot: {}", err),
            );
            (false, Vec::new())
        }
    };

    let snapshot = WindowsUpdateSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        created_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        restore_pending: false,
        tasks_query_ok,
        services,
        registry,
        tasks,
    };

    let path = win_update_snapshot_path();
    let json = serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?;
    write_atomic_str(&path, &json)?;

    audit.push(
        "OK",
        "WIN_UPDATE",
        "Create Save File",
        &format!(
            "Saved {} services, {} reg keys, {} tasks",
            snapshot.services.len(),
            snapshot.registry.len(),
            snapshot.tasks.len()
        ),
    );

    Ok(path)
}

pub fn detect_and_diff() -> SnapshotStatus {
    let path = win_update_snapshot_path();
    if !path.is_file() {
        return SnapshotStatus {
            found_path: None,
            created_at: String::new(),
            health: SnapshotHealth::Missing,
            diffs: Vec::new(),
            warnings: Vec::new(),
        };
    }

    let raw = match fs::read_to_string(&path) {
        Ok(r) => r,
        Err(err) => {
            return SnapshotStatus {
                found_path: Some(path),
                created_at: "Unreadable".to_string(),
                health: SnapshotHealth::Unreadable(err.to_string()),
                diffs: Vec::new(),
                warnings: vec![format!("Could not read snapshot file: {}", err)],
            };
        }
    };

    let snapshot: WindowsUpdateSnapshot = match serde_json::from_str(&raw) {
        Ok(s) => s,
        Err(err) => {
            let quarantined = quarantine_corrupt_file(&path);
            let mut warnings = vec![format!("Snapshot JSON is invalid: {}", err)];
            if let Some(q) = quarantined {
                warnings.push(format!("Preserved corrupt copy at: {}", q.display()));
            }
            return SnapshotStatus {
                found_path: Some(path),
                created_at: "Invalid JSON".to_string(),
                health: SnapshotHealth::Corrupt(err.to_string()),
                diffs: Vec::new(),
                warnings,
            };
        }
    };

    if snapshot.services.is_empty() && snapshot.registry.is_empty() && snapshot.tasks.is_empty() {
        return SnapshotStatus {
            found_path: Some(path),
            created_at: snapshot.created_at,
            health: SnapshotHealth::Incomplete("Snapshot contains no services, registry keys, or tasks.".to_string()),
            diffs: Vec::new(),
            warnings: vec!["Snapshot is empty or incomplete; recreate a valid snapshot.".to_string()],
        };
    }

    let mut diffs = Vec::new();
    let mut warnings = Vec::new();
    if !snapshot.tasks_query_ok {
        warnings.push("Scheduled task query failed when this snapshot was created; task diffs may be incomplete.".to_string());
    }

    let live_services = scan_all_services_reg();
    for (name, old_svc) in &snapshot.services {
        if has_session_hex_suffix(name) {
            continue;
        }
        // Never treat boot/system drivers as user-configurable services.
        if matches!(old_svc.start, 0 | 1) {
            continue;
        }
        if let Some(cur) = live_services.get(name) {
            if matches!(cur.start, 0 | 1) {
                continue;
            }
            if cur.start != old_svc.start || cur.delayed != old_svc.delayed {
                let old_lbl = StartMode::from_reg(old_svc.start, old_svc.delayed).label();
                let new_lbl = StartMode::from_reg(cur.start, cur.delayed).label();
                diffs.push(DiffItem {
                    category: "Service",
                    target: name.clone(),
                    detail: format!("{} -> {}", old_lbl, new_lbl),
                    kind: DiffKind::Service {
                        name: name.clone(),
                        old_start: old_svc.start,
                        old_delayed: old_svc.delayed,
                        new_label: new_lbl.to_string(),
                    },
                });
            }
        }
    }

    let live_reg = registry_tweaks::snapshot_tracked_entries();
    for old_r in &snapshot.registry {
        if let Some(cur_r) = live_reg
            .iter()
            .find(|r| r.hive == old_r.hive && r.path == old_r.path && r.name == old_r.name)
            && (cur_r.existed != old_r.existed || cur_r.val_type != old_r.val_type || cur_r.value != old_r.value) {
                let old_str = if old_r.existed {
                    old_r.value.clone()
                } else {
                    "<Not Set>".to_string()
                };
                let cur_str = if cur_r.existed {
                    cur_r.value.clone()
                } else {
                    "<Not Set>".to_string()
                };
                diffs.push(DiffItem {
                    category: "Registry",
                    target: format!("{} ({})", old_r.tweak_title, old_r.name),
                    detail: format!("{} -> {}", old_str, cur_str),
                    kind: DiffKind::Registry {
                        snapshot: old_r.clone(),
                        current_desc: cur_str,
                    },
                });
            }
    }

    match query_all_tasks() {
        Ok(live_tasks) => {
            for old_t in &snapshot.tasks {
                if let Some(cur_t) = live_tasks.iter().find(|t| {
                    t.path.eq_ignore_ascii_case(&old_t.path)
                        && t.name.eq_ignore_ascii_case(&old_t.name)
                })
                    && cur_t.enabled != old_t.enabled {
                        let old_s = if old_t.enabled { "Enabled" } else { "Disabled" };
                        let cur_s = if cur_t.enabled { "Enabled" } else { "Disabled" };
                        diffs.push(DiffItem {
                            category: "Task",
                            target: format!("{}{}", old_t.path, old_t.name),
                            detail: format!("{} -> {}", old_s, cur_s),
                            kind: DiffKind::Task {
                                path: old_t.path.clone(),
                                name: old_t.name.clone(),
                                old_enabled: old_t.enabled,
                                new_enabled: cur_t.enabled,
                            },
                        });
                    }
            }
        }
        Err(err) => {
            warnings.push(format!("Scheduled tasks check failed: {}", err));
        }
    }

    let health = if snapshot.restore_pending {
        SnapshotHealth::RestorePending(
            "Previous restore left unresolved items. Retry or review before deleting.".to_string(),
        )
    } else {
        SnapshotHealth::Valid
    };

    SnapshotStatus {
        found_path: Some(path),
        created_at: snapshot.created_at,
        health,
        diffs,
        warnings,
    }
}

pub fn restore_snapshot_diffs(
    diffs: &[DiffItem],
    audit: &mut AuditSession,
) -> (usize, usize, Vec<String>) {
    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    let mut error_notes = Vec::new();

    let mut pending_services = BTreeMap::new();
    let mut pending_registry = Vec::new();
    let mut pending_tasks = Vec::new();

    for diff in diffs {
        match &diff.kind {
            DiffKind::Service {
                name,
                old_start,
                old_delayed,
                new_label,
            } => {
                if matches!(*old_start, 0 | 1) {
                    audit.push(
                        "SKIP",
                        "UPD_RESTORE",
                        name,
                        "Skipped boot/system driver start mode",
                    );
                    continue;
                }
                let mode = StartMode::from_reg(*old_start, *old_delayed);
                if let Some(sc_arg) = mode.sc_arg() {
                    match services_mgr::configure_service(name, sc_arg, mode) {
                        Ok(()) => {
                            if matches!(mode, StartMode::Disabled | StartMode::Manual)
                                && let Err(stop_err) = services_mgr::stop_service_cmd(name)
                            {
                                audit.push(
                                    "WARN",
                                    "UPD_RESTORE",
                                    name,
                                    &format!("Start mode restored, stop note: {}", stop_err),
                                );
                            }
                            ok_count += 1;
                            audit.push(
                                "OK",
                                "UPD_RESTORE",
                                name,
                                &format!("{} -> {}", new_label, mode.label()),
                            );
                        }
                        Err(err) => {
                            err_count += 1;
                            let reason = format!(
                                "Service '{}': {} (likely protected by Windows PPL/TrustedInstaller)",
                                name, err
                            );
                            audit.push("ERR", "UPD_RESTORE", name, &reason);
                            error_notes.push(reason);
                            pending_services.insert(
                                name.clone(),
                                ServiceSnapshot {
                                    name: name.clone(),
                                    start: *old_start,
                                    delayed: *old_delayed,
                                },
                            );
                        }
                    }
                }
            }
            DiffKind::Registry {
                snapshot,
                current_desc,
            } => match registry_tweaks::restore_tracked_snapshot(snapshot) {
                Ok(()) => {
                    ok_count += 1;
                    audit.push(
                        "OK",
                        "UPD_RESTORE",
                        &snapshot.name,
                        &format!("{} -> {}", current_desc, snapshot.value),
                    );
                }
                Err(err) => {
                    err_count += 1;
                    let reason = format!("Registry '{}': {}", snapshot.name, err);
                    audit.push("ERR", "UPD_RESTORE", &snapshot.name, &reason);
                    error_notes.push(reason);
                    pending_registry.push(snapshot.clone());
                }
            },
            DiffKind::Task {
                path,
                name,
                old_enabled,
                new_enabled,
            } => {
                let full_tn = format!("{}{}", path, name);
                if !is_allowed_task_path(&full_tn) {
                    err_count += 1;
                    let reason = format!("Task '{}' rejected by path allowlist", full_tn);
                    audit.push("SKIP", "UPD_RESTORE", &full_tn, &reason);
                    error_notes.push(reason);
                    continue;
                }
                let flag = if *old_enabled { "/ENABLE" } else { "/DISABLE" };
                match run_hidden("schtasks.exe", &["/Change", "/TN", &full_tn, flag]) {
                    Ok(_) => {
                        ok_count += 1;
                        audit.push(
                            "OK",
                            "UPD_RESTORE",
                            &full_tn,
                            &format!("enabled={} -> {}", new_enabled, old_enabled),
                        );
                    }
                    Err(err) => {
                        err_count += 1;
                        let reason = format!("Task '{}': {}", full_tn, err);
                        audit.push("ERR", "UPD_RESTORE", &full_tn, &reason);
                        error_notes.push(reason);
                        pending_tasks.push(TaskSnapshot {
                            path: path.clone(),
                            name: name.clone(),
                            enabled: *old_enabled,
                        });
                    }
                }
            }
        }
    }

    let snap_path = win_update_snapshot_path();
    if err_count == 0 {
        if let Err(err) = fs::remove_file(&snap_path) {
            let msg = format!("Could not remove snapshot file: {}", err);
            audit.push("WARN", "UPD_RESTORE", "Snapshot Cleanup", &msg);
            error_notes.push(msg);
        } else {
            audit.push("OK", "UPD_RESTORE", "Snapshot Cleanup", "Deleted snapshot JSON");
        }
    } else {
        // Keep only the failed items in the snapshot atomically so the user can retry.
        let pending = WindowsUpdateSnapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            created_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            restore_pending: true,
            tasks_query_ok: true,
            services: pending_services,
            registry: pending_registry,
            tasks: pending_tasks,
        };
        match serde_json::to_string_pretty(&pending)
            .map_err(|e| e.to_string())
            .and_then(|json| write_atomic_str(&snap_path, &json))
        {
            Ok(()) => {
                audit.push(
                    "WARN",
                    "UPD_RESTORE",
                    "Snapshot Retained",
                    &format!("{} failed item(s) retained for retry", err_count),
                );
            }
            Err(err) => {
                let msg = format!("Could not persist pending snapshot retries: {}", err);
                audit.push("ERR", "UPD_RESTORE", "Snapshot Retained", &msg);
                error_notes.push(msg);
            }
        }
    }

    (ok_count, err_count, error_notes)
}

pub fn delete_snapshot_file() -> Result<(), String> {
    let path = win_update_snapshot_path();
    if path.is_file() {
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn scan_all_services_reg() -> BTreeMap<String, ServiceSnapshot> {
    let mut map = BTreeMap::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(root) = hklm.open_subkey_with_flags(SERVICES_REG_PATH, KEY_READ) else {
        return map;
    };

    for name in root.enum_keys().filter_map(Result::ok) {
        if has_session_hex_suffix(&name) {
            continue;
        }
        let Ok(sub) = root.open_subkey_with_flags(&name, KEY_READ) else {
            continue;
        };
        let Ok(start) = sub.get_value::<u32, _>("Start") else {
            continue;
        };
        let delayed: u32 = sub.get_value("DelayedAutostart").unwrap_or(0);
        map.insert(
            name.clone(),
            ServiceSnapshot {
                name,
                start,
                delayed,
            },
        );
    }

    map
}

fn query_all_tasks() -> Result<Vec<TaskSnapshot>, String> {
    let ps = "Get-ScheduledTask | ForEach-Object { [PSCustomObject]@{ Path=$_.TaskPath; Name=$_.TaskName; State=$_.State.ToString() } } | ConvertTo-Json -Compress";
    let out = run_hidden(
        "powershell.exe",
        &["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
    )?;

    let trimmed = out.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let rows: Vec<PsTaskRow> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| format!("Task JSON parse error: {}", e))?
    } else if trimmed.starts_with('{') {
        vec![serde_json::from_str(trimmed).map_err(|e| format!("Task JSON parse error: {}", e))?]
    } else {
        return Err("Unexpected PowerShell output while querying scheduled tasks".to_string());
    };

    Ok(rows
        .into_iter()
        .map(|r| TaskSnapshot {
            path: r.path,
            name: r.name,
            enabled: !r.state.eq_ignore_ascii_case("Disabled"),
        })
        .collect())
}

fn has_session_hex_suffix(name: &str) -> bool {
    if let Some(pos) = name.rfind('_') {
        let suffix = &name[pos + 1..];
        return (4..=8).contains(&suffix.len())
            && suffix.chars().all(|c| c.is_ascii_hexdigit());
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_task_path_rejects_traversal() {
        assert!(is_allowed_task_path("\\Microsoft\\Windows\\Maps\\MapsUpdateTask"));
        assert!(!is_allowed_task_path("\\Custom\\BadTask"));
        assert!(!is_allowed_task_path("\\Microsoft\\..\\Evil"));
    }

    #[test]
    fn snapshot_legacy_json_deserializes() {
        let raw = r#"{
            "created_at": "2026-01-01 00:00:00",
            "services": { "DiagTrack": { "name": "DiagTrack", "start": 2, "delayed": 0 } },
            "registry": [],
            "tasks": []
        }"#;
        let parsed: WindowsUpdateSnapshot = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.schema_version, 0);
        assert!(!parsed.restore_pending);
    }
}