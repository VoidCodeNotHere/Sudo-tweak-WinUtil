use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};
use serde::{Deserialize, Serialize};

use crate::benchmark::{self, BenchmarkSuite, HardwareDiagnostics};
use crate::extras::{self, DebloatItem, QuickCleanDetachedResult, QuickCleanId, QuickCleanSpec};
use crate::process_mgr::{ProcessGroup, ProcessManager};
use crate::registry_tweaks::{self, RegistryTweak, TweakCategory, TweakState};
use crate::services_mgr::{
    self, ImpactLevel, InstalledService, LiveState, ServiceCategory, ServiceEntry, ServicePreset,
    StartMode,
};
use crate::win_update::{self, CuratedTask, SnapshotHealth, SnapshotStatus};
use crate::workspace::{self, AuditSession, BackupLoadStatus, BackupStore};

const LOGO_BYTES: &[u8] = include_bytes!("../assets/logo.png");

const BG_SIDEBAR: Color32 = Color32::from_rgb(16, 19, 26);
const BG_MAIN: Color32 = Color32::from_rgb(22, 26, 34);
const BG_CARD: Color32 = Color32::from_rgb(30, 35, 46);
const BG_LOG: Color32 = Color32::from_rgb(11, 13, 19);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(46, 54, 70);
const ACCENT_BLUE: Color32 = Color32::from_rgb(59, 130, 246);
const ACCENT_INDIGO: Color32 = Color32::from_rgb(99, 102, 241);
const ACCENT_RED: Color32 = Color32::from_rgb(220, 38, 38);
const ACCENT_GREEN: Color32 = Color32::from_rgb(22, 163, 74);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184);
const STATUS_OK: Color32 = Color32::from_rgb(34, 197, 94);
const STATUS_WARN: Color32 = Color32::from_rgb(245, 158, 11);
const STATUS_ERR: Color32 = Color32::from_rgb(248, 113, 113);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Presets,
    Processes,
    Services,
    AllServices,
    Registry,
    DebloatClean,
    WinUpdates,
    Benchmark,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PresetKind {
    FullGaming,
    SafeBalanced,
    LowEndPc,
    LowRam,
}

#[derive(Clone)]
enum PendingConfirm {
    TerminateProcesses,
    DebloatSelected,
    QuickClean(QuickCleanSpec),
    RestoreAllBackup,
}

#[derive(Clone)]
struct LogLine {
    tag: String,
    text: String,
    color: Color32,
}

#[derive(Serialize, Deserialize)]
struct ProfilePayload {
    #[serde(default)]
    schema_version: u32,
    services: Vec<String>,
    #[serde(default)]
    service_targets: BTreeMap<String, String>,
    registry: Vec<String>,
    debloat: Vec<String>,
}

pub struct SudoTweakApp {
    tab: ActiveTab,
    logo: Option<egui::TextureHandle>,
    is_admin: bool,
    power_plan: String,
    drive_type: String,
    ram_used_gb: f64,
    ram_total_gb: f64,
    ram_last_refresh: Instant,
    show_log: bool,
    backup: BackupStore,
    backup_status: BackupLoadStatus,
    proc_mgr: Option<ProcessManager>,
    processes: Vec<ProcessGroup>,
    proc_search: String,
    services: Vec<ServiceEntry>,
    svc_filter: Option<ServiceCategory>,
    svc_search: String,
    all_services: Vec<InstalledService>,
    all_svc_search: String,
    tweaks: Vec<RegistryTweak>,
    tweak_filter: Option<TweakCategory>,
    debloat_items: Vec<DebloatItem>,
    win_update_status: SnapshotStatus,
    curated_tasks: Vec<CuratedTask>,
    hw_info: HardwareDiagnostics,
    latest_bench: Option<BenchmarkSuite>,
    baseline_bench: Option<BenchmarkSuite>,
    bench_rx: Option<Receiver<BenchmarkSuite>>,
    bench_running: bool,
    clean_rx: Option<Receiver<QuickCleanDetachedResult>>,
    clean_running: bool,
    clean_active_title: Option<String>,
    logs: Vec<LogLine>,
    pending_confirm: Option<PendingConfirm>,
}

impl SudoTweakApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_visuals(&cc.egui_ctx);
        let logo = load_logo_texture(&cc.egui_ctx);
        let is_admin = is_process_elevated();
        let power_plan = extras::current_power_plan_name();
        let drive_type = extras::detect_system_drive_type();
        let (ram_used_gb, ram_total_gb) = extras::current_ram_gb();
        let backup_load = workspace::load_backup_checked();
        let backup = backup_load.store;
        let backup_status = backup_load.status;

        let mut logs = Vec::new();
        let (proc_mgr, processes) = match ProcessManager::new() {
            Ok(mut mgr) => {
                let list = mgr.scan(None);
                logs.push(LogLine {
                    tag: "INFO".to_string(),
                    text: format!(
                        "Workspace ready at {}",
                        workspace::data_dir().to_string_lossy()
                    ),
                    color: ACCENT_BLUE,
                });
                (Some(mgr), list)
            }
            Err(err) => {
                logs.push(LogLine {
                    tag: "ERR".to_string(),
                    text: format!("Process scanner error: {}", err),
                    color: STATUS_ERR,
                });
                (None, Vec::new())
            }
        };

        let services = services_mgr::load_services();
        let all_services = services_mgr::enumerate_all_installed_services();
        let tweaks = registry_tweaks::load_tweaks();
        let debloat_items = extras::load_debloat_items();
        let win_update_status = win_update::detect_and_diff();
        let curated_tasks = win_update::load_curated_tasks();
        let hw_info = benchmark::inspect_hardware();

        if let Some(warn_msg) = backup_status.warning_message() {
            let mut detail = format!("Backup ({}): {}", backup_load.path.display(), warn_msg);
            if let Some(q) = &backup_load.quarantined_path {
                detail.push_str(&format!(" Quarantined copy: {}", q.display()));
            }
            logs.push(LogLine {
                tag: "WARN".to_string(),
                text: detail,
                color: STATUS_WARN,
            });
        }
        if let Some(p) = &win_update_status.found_path {
            logs.push(LogLine {
                tag: "WARN".to_string(),
                text: format!(
                    "Windows Update snapshot found ({} diff(s)) at {}",
                    win_update_status.diffs.len(),
                    p.to_string_lossy()
                ),
                color: STATUS_WARN,
            });
        }

        Self {
            tab: ActiveTab::Processes,
            logo,
            is_admin,
            power_plan,
            drive_type,
            ram_used_gb,
            ram_total_gb,
            ram_last_refresh: Instant::now(),
            show_log: true,
            backup,
            backup_status,
            proc_mgr,
            processes,
            proc_search: String::new(),
            services,
            svc_filter: None,
            svc_search: String::new(),
            all_services,
            all_svc_search: String::new(),
            tweaks,
            tweak_filter: None,
            debloat_items,
            win_update_status,
            curated_tasks,
            hw_info,
            latest_bench: None,
            baseline_bench: None,
            bench_rx: None,
            bench_running: false,
            clean_rx: None,
            clean_running: false,
            clean_active_title: None,
            logs,
            pending_confirm: None,
        }
    }

    fn push_log(&mut self, tag: &str, text: String, color: Color32) {
        self.logs.push(LogLine {
            tag: tag.to_string(),
            text,
            color,
        });
        if self.logs.len() > 120 {
            let drain = self.logs.len() - 120;
            self.logs.drain(0..drain);
        }
    }

    fn finalize_audit(&mut self, audit: AuditSession) {
        if let Err(err) = workspace::save_backup(&self.backup) {
            self.push_log("ERR", format!("Failed to save backup.json: {}", err), STATUS_ERR);
        }
        match audit.finish() {
            Ok(path) => self.push_log(
                "AUDIT",
                format!("Audit report updated: {}", path.to_string_lossy()),
                STATUS_OK,
            ),
            Err(err) => self.push_log("ERR", format!("Audit log error: {}", err), STATUS_ERR),
        }
    }

    fn refresh_ram_now(&mut self) {
        let (u, t) = extras::current_ram_gb();
        self.ram_used_gb = u;
        self.ram_total_gb = t;
        self.ram_last_refresh = Instant::now();
    }

    fn select_preset(&mut self, kind: PresetKind) {
        let is_hdd = self.drive_type.eq_ignore_ascii_case("HDD");
        match kind {
            PresetKind::FullGaming => {
                services_mgr::apply_preset(&mut self.services, ServicePreset::GamingOnly);
                for t in &mut self.tweaks {
                    t.selected = t.id != "disable_hibernation_reg";
                }
            }
            PresetKind::SafeBalanced => {
                services_mgr::apply_preset(&mut self.services, ServicePreset::Minimal);
                for t in &mut self.tweaks {
                    t.selected = matches!(
                        t.id,
                        "disable_gamedvr"
                            | "mouse_raw"
                            | "ntfs_last_access"
                            | "fast_ui_timeouts"
                            | "disable_startup_delay"
                            | "disable_telemetry"
                            | "disable_start_bing"
                            | "disable_consumer_features"
                            | "disable_cdm_suggestions"
                    );
                }
            }
            PresetKind::LowEndPc => {
                services_mgr::apply_preset(&mut self.services, ServicePreset::Recommended);
                for t in &mut self.tweaks {
                    t.selected = t.category == TweakCategory::Performance
                        || t.category == TweakCategory::PrivacyAndAi;
                    if is_hdd && t.id == "disable_hibernation_reg" {
                        t.selected = false;
                    }
                }
            }
            PresetKind::LowRam => {
                services_mgr::apply_preset(&mut self.services, ServicePreset::Recommended);
                for t in &mut self.tweaks {
                    t.selected = matches!(
                        t.id,
                        "disable_bg_apps"
                            | "disable_transparency"
                            | "disable_copilot_recall"
                            | "disable_telemetry"
                            | "disable_consumer_features"
                    );
                }
            }
        }
    }

    fn ensure_backup_safe(&mut self) -> bool {
        if self.backup_status.is_safe_to_mutate() {
            return true;
        }
        if let Some(msg) = self.backup_status.warning_message() {
            self.push_log("BACKUP", msg, STATUS_WARN);
        }
        false
    }

    fn apply_preset_now(&mut self, kind: PresetKind) {
        if !self.ensure_backup_safe() {
            return;
        }
        self.select_preset(kind);
        let label = match kind {
            PresetKind::FullGaming => "PRESET_FULL_GAMING",
            PresetKind::SafeBalanced => "PRESET_SAFE_BALANCED",
            PresetKind::LowEndPc => "PRESET_LOW_END_PC",
            PresetKind::LowRam => "PRESET_LOW_RAM",
        };
        let _ = workspace::write_recovery_journal(
            "APPLY_PRESET",
            label,
            workspace::JournalState::InProgress,
            "Applying preset changes",
        );
        let mut audit = AuditSession::start(label);
        let (svc_ok, svc_err) =
            services_mgr::apply_and_stop_selected(&mut self.services, &mut self.backup, &mut audit);
        let (reg_ok, reg_err) =
            registry_tweaks::apply_selected_tweaks(&mut self.tweaks, &mut self.backup, &mut audit);
        registry_tweaks::refresh_tweak_states(&mut self.tweaks);
        if matches!(kind, PresetKind::LowRam | PresetKind::LowEndPc) {
            audit.push("SKIP", "RAM", "Free RAM", "Manual only — skipped during preset apply");
            self.refresh_ram_now();
        }
        self.all_services = services_mgr::enumerate_all_installed_services();
        self.finalize_audit(audit);
        let total_err = svc_err + reg_err;
        if total_err == 0 {
            let _ = workspace::clear_recovery_journal();
        } else {
            let _ = workspace::write_recovery_journal(
                "APPLY_PRESET",
                label,
                workspace::JournalState::PartiallyApplied,
                &format!("{} error(s) occurred during preset apply", total_err),
            );
        }
        self.push_log(
            if total_err == 0 { "OK" } else { "WARN" },
            format!(
                "Preset applied: {} service(s), {} registry group(s), {} error(s).",
                svc_ok, reg_ok, total_err
            ),
            if total_err == 0 { STATUS_OK } else { STATUS_WARN },
        );
    }

    fn refresh_processes(&mut self) {
        let keep_set: HashSet<String> = self
            .processes
            .iter()
            .filter(|p| p.keep)
            .map(|p| p.key.clone())
            .collect();

        let new_list = match self.proc_mgr.as_mut() {
            Some(mgr) => mgr.scan(Some(&keep_set)),
            None => return,
        };
        self.processes = new_list;
        self.push_log("INFO", "Process list refreshed.".to_string(), ACCENT_BLUE);
    }

    fn execute_process_termination(&mut self) {
        let keep_set: HashSet<String> = self
            .processes
            .iter()
            .filter(|p| p.keep)
            .map(|p| p.key.clone())
            .collect();
        let targets: Vec<crate::process_mgr::ProcessIdentity> = self
            .processes
            .iter()
            .filter(|p| !p.keep && !p.protected)
            .flat_map(|p| p.instances.iter().cloned())
            .collect();

        let (report, new_list) = match self.proc_mgr.as_mut() {
            Some(mgr) => {
                let r = mgr.terminate_targets(&targets);
                let l = mgr.scan(Some(&keep_set));
                (r, l)
            }
            None => return,
        };
        self.processes = new_list;

        let mut audit = AuditSession::start("PROCESS_TERMINATE");
        audit.push(
            "OK",
            "PROCESS",
            "Unkept Processes",
            &format!(
                "Terminated {}, vanished {}, pid_reused {}, protected {}, denied {}",
                report.killed_count,
                report.vanished_count,
                report.pid_reused_count,
                report.protected_count,
                report.failed.len()
            ),
        );
        self.finalize_audit(audit);
        self.refresh_ram_now();

        if report.failed.is_empty() {
            self.push_log(
                "OK",
                format!("Terminated {} process instance(s).", report.killed_count),
                STATUS_OK,
            );
        } else {
            self.push_log(
                "WARN",
                format!(
                    "Terminated {} instance(s); {} denied/protected.",
                    report.killed_count,
                    report.failed.len()
                ),
                STATUS_WARN,
            );
        }
    }

    fn execute_restore_all(&mut self) {
        let mut audit = AuditSession::start("RESTORE_ALL_BACKUP");
        let (svc_ok, svc_err) =
            services_mgr::restore_all_services(&mut self.services, &mut self.backup, &mut audit);
        let (reg_ok, reg_err) =
            registry_tweaks::restore_all_registry(&mut self.tweaks, &mut self.backup, &mut audit);
        self.all_services = services_mgr::enumerate_all_installed_services();
        self.finalize_audit(audit);
        if svc_err + reg_err == 0 {
            let _ = workspace::clear_recovery_journal();
            if matches!(self.backup_status, BackupLoadStatus::RecoveryRequired(_)) {
                self.backup_status = BackupLoadStatus::Valid;
            }
        }
        self.push_log(
            if svc_err + reg_err == 0 { "OK" } else { "WARN" },
            format!(
                "Restored {} service(s) and {} registry group(s) ({} error(s)).",
                svc_ok,
                reg_ok,
                svc_err + reg_err
            ),
            if svc_err + reg_err == 0 { STATUS_OK } else { STATUS_WARN },
        );
    }

    fn save_profile_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("sudo_tweak_profile.json")
            .add_filter("JSON Profile", &["json"])
            .save_file()
        else {
            return;
        };

        let payload = ProfilePayload {
            schema_version: workspace::BACKUP_SCHEMA_VERSION,
            services: self
                .services
                .iter()
                .filter(|s| s.selected)
                .map(|s| s.name.to_string())
                .collect(),
            service_targets: self
                .services
                .iter()
                .filter(|s| s.selected)
                .filter_map(|s| s.target.sc_arg().map(|arg| (s.name.to_string(), arg.to_string())))
                .collect(),
            registry: self
                .tweaks
                .iter()
                .filter(|t| t.selected)
                .map(|t| t.id.to_string())
                .collect(),
            debloat: self
                .debloat_items
                .iter()
                .filter(|d| d.selected)
                .map(|d| d.spec.id.to_string())
                .collect(),
        };

        match serde_json::to_string_pretty(&payload)
            .map_err(|e| e.to_string())
            .and_then(|j| workspace::write_atomic_str(&path, &j))
        {
            Ok(()) => self.push_log(
                "OK",
                format!("Profile saved to {}", path.to_string_lossy()),
                STATUS_OK,
            ),
            Err(err) => self.push_log("ERR", format!("Profile save failed: {}", err), STATUS_ERR),
        }
    }

    fn load_profile_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("JSON Profile", &["json"])
            .pick_file()
        else {
            return;
        };

        let Ok(raw) = fs::read_to_string(&path) else {
            self.push_log("ERR", "Could not read profile file.".to_string(), STATUS_ERR);
            return;
        };
        let Ok(payload) = serde_json::from_str::<ProfilePayload>(&raw) else {
            self.push_log("ERR", "Invalid profile JSON format.".to_string(), STATUS_ERR);
            return;
        };
        if payload.schema_version > workspace::BACKUP_SCHEMA_VERSION {
            self.push_log(
                "ERR",
                format!(
                    "Unsupported profile schema version {} (max {}).",
                    payload.schema_version,
                    workspace::BACKUP_SCHEMA_VERSION
                ),
                STATUS_ERR,
            );
            return;
        }

        let svc_set: HashSet<String> = payload.services.into_iter().collect();
        let reg_set: HashSet<String> = payload.registry.into_iter().collect();
        let deb_set: HashSet<String> = payload.debloat.into_iter().collect();

        for svc in &mut self.services {
            svc.selected = svc_set.contains(svc.name);
            if svc.selected
                && let Some(arg) = payload.service_targets.get(svc.name)
            {
                svc.target = match arg.as_str() {
                    "auto" => StartMode::Auto,
                    "delayed-auto" => StartMode::DelayedAuto,
                    "demand" => StartMode::Manual,
                    "disabled" => StartMode::Disabled,
                    _ => svc.target,
                };
            }
        }
        for tw in &mut self.tweaks {
            tw.selected = reg_set.contains(tw.id);
        }
        for d in &mut self.debloat_items {
            d.selected = deb_set.contains(d.spec.id);
        }

        self.push_log(
            "OK",
            format!("Loaded profile from {}", path.to_string_lossy()),
            STATUS_OK,
        );
    }

    fn draw_sidebar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::left("sidebar")
            .resizable(false)
            .exact_size(228.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_SIDEBAR)
                    .inner_margin(Margin::same(14))
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some(tex) = &self.logo {
                        ui.add(
                            egui::Image::new(tex)
                                .fit_to_exact_size(Vec2::new(38.0, 38.0))
                                .corner_radius(CornerRadius::same(8)),
                        );
                    } else {
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::new(38.0, 38.0), egui::Sense::hover());
                        ui.painter().rect_filled(rect, CornerRadius::same(8), ACCENT_INDIGO);
                        ui.painter().text(
                            rect.center(),
                            egui::Align2::CENTER_CENTER,
                            "ST",
                            egui::FontId::proportional(15.0),
                            Color32::WHITE,
                        );
                    }
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("sudo tweak")
                                .size(17.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new("Windows Utility")
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                    });
                });

                ui.add_space(14.0);
                ui.label(RichText::new("MODULES").size(10.5).strong().color(TEXT_MUTED));
                ui.add_space(5.0);

                self.nav_button(ui, ActiveTab::Presets, "Presets");
                self.nav_button(ui, ActiveTab::Processes, "Processes");
                self.nav_button(ui, ActiveTab::Services, "Services");
                self.nav_button(ui, ActiveTab::AllServices, "All Services");
                self.nav_button(ui, ActiveTab::Registry, "Gaming & Registry");
                self.nav_button(ui, ActiveTab::DebloatClean, "Debloat & Clean");
                self.nav_button(ui, ActiveTab::WinUpdates, "Windows Updates");
                self.nav_button(ui, ActiveTab::Benchmark, "Benchmark & HW");

                ui.add_space(10.0);
                ui.label(RichText::new("PROFILES").size(10.5).strong().color(TEXT_MUTED));
                ui.add_space(5.0);
                ui.horizontal(|ui| {
                    if ui.add(action_button("Save", BG_CARD)).clicked() {
                        self.save_profile_dialog();
                    }
                    if ui.add(action_button("Load", BG_CARD)).clicked() {
                        self.load_profile_dialog();
                    }
                });

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.label(
                        RichText::new(format!("Drive: {} | Power: {}", self.drive_type, self.power_plan))
                            .size(10.5)
                            .color(TEXT_MUTED),
                    );
                    ui.add_space(4.0);
                    if self.is_admin {
                        badge(ui, "Admin: Active", Color32::from_rgb(20, 83, 45), STATUS_OK);
                    } else {
                        badge(ui, "Standard User", Color32::from_rgb(120, 53, 15), STATUS_WARN);
                    }
                    ui.add_space(8.0);
                    if self.ram_last_refresh.elapsed().as_secs() >= 3 {
                        self.refresh_ram_now();
                    }
                    ui.ctx().request_repaint_after(Duration::from_secs(3));

                    if ui.add(action_button("Free RAM Now", ACCENT_INDIGO)).clicked() {
                        let mut audit = AuditSession::start("FREE_RAM");
                        match extras::free_ram_now(&mut audit) {
                            Ok(msg) => {
                                self.refresh_ram_now();
                                self.push_log("OK", msg, STATUS_OK);
                            }
                            Err(err) => self.push_log("ERR", err, STATUS_ERR),
                        }
                        self.finalize_audit(audit);
                    }
                    let ratio = if self.ram_total_gb > 0.0 {
                        (self.ram_used_gb / self.ram_total_gb).clamp(0.0, 1.0) as f32
                    } else {
                        0.0
                    };
                    ui.add(egui::ProgressBar::new(ratio).desired_height(6.0));
                    ui.label(
                        RichText::new(format!(
                            "RAM: {:.1} / {:.1} GB",
                            self.ram_used_gb, self.ram_total_gb
                        ))
                        .size(11.0)
                        .color(TEXT_PRIMARY),
                    );
                });
            });
    }

    fn nav_button(&mut self, ui: &mut egui::Ui, target: ActiveTab, label: &str) {
        let active = self.tab == target;
        let fill = if active { ACCENT_BLUE } else { Color32::TRANSPARENT };
        let text_col = if active { Color32::WHITE } else { TEXT_PRIMARY };

        let btn = egui::Button::new(RichText::new(label).size(13.0).color(text_col))
            .fill(fill)
            .corner_radius(CornerRadius::same(6))
            .min_size(Vec2::new(ui.available_width(), 30.0));

        if ui.add(btn).clicked() {
            self.tab = target;
        }
        ui.add_space(2.0);
    }

    fn draw_log_drawer(&mut self, ui: &mut egui::Ui) {
        let panel_height = if self.show_log { 126.0 } else { 42.0 };
        egui::Panel::bottom("exec_log")
            .resizable(false)
            .exact_size(panel_height)
            .frame(
                egui::Frame::new()
                    .fill(BG_SIDEBAR)
                    .inner_margin(Margin::symmetric(14, 8))
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("EXECUTION LOG").size(11.0).strong().color(TEXT_MUTED));
                    if !self.show_log
                        && let Some(last) = self.logs.last() {
                            ui.label(
                                RichText::new(format!("— [{}] {}", last.tag, last.text))
                                    .size(11.0)
                                    .color(last.color),
                            );
                        }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let toggle_lbl = if self.show_log { "Hide Log" } else { "Show Log" };
                        if ui.add(action_button(toggle_lbl, BG_CARD)).clicked() {
                            self.show_log = !self.show_log;
                        }
                        if ui.add(action_button("Restore All Backup", ACCENT_INDIGO)).clicked() {
                            self.pending_confirm = Some(PendingConfirm::RestoreAllBackup);
                        }
                    });
                });
                if self.show_log {
                    ui.add_space(4.0);
                    egui::Frame::new()
                        .fill(BG_LOG)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .stick_to_bottom(true)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    for line in &self.logs {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(format!("[{}]", line.tag))
                                                    .size(11.5)
                                                    .monospace()
                                                    .strong()
                                                    .color(line.color),
                                            );
                                            ui.label(
                                                RichText::new(&line.text)
                                                    .size(11.5)
                                                    .monospace()
                                                    .color(TEXT_PRIMARY),
                                            );
                                        });
                                    }
                                });
                        });
                }
            });
    }

    fn draw_presets_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("One-Click Optimization Presets").size(20.0).strong().color(TEXT_PRIMARY));
        ui.label(
            RichText::new("Choose a ready-made profile to select or apply Services + Registry optimizations together with full backup.")
                .size(12.5)
                .color(TEXT_MUTED),
        );
        ui.add_space(10.0);

        let is_hdd = self.drive_type.eq_ignore_ascii_case("HDD");
        let hint = if is_hdd {
            format!(
                "Detected {:.1} GB RAM on an HDD system drive. Recommended: Low-End PC or Safe & Balanced (keeps Hibernation/Fast Startup enabled).",
                self.ram_total_gb
            )
        } else if self.ram_total_gb <= 8.5 {
            format!(
                "Detected {:.1} GB RAM on {} drive. Recommended: Low RAM or Low-End PC preset.",
                self.ram_total_gb, self.drive_type
            )
        } else {
            format!(
                "Detected {:.1} GB RAM on {} drive. Recommended: Full Gaming or Safe & Balanced preset.",
                self.ram_total_gb, self.drive_type
            )
        };

        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                badge(ui, "HARDWARE HINT", Color32::from_rgb(30, 58, 138), TEXT_PRIMARY);
                ui.label(RichText::new(hint).size(12.0).color(TEXT_PRIMARY));
            });
        });

        ui.add_space(12.0);
        let cards = [
            (
                PresetKind::FullGaming,
                "Full Gaming",
                "GAMING",
                Color32::from_rgb(30, 58, 138),
                "Applies Gaming Only services (stops Telemetry, Search/SysMain, GameDVR) + MMCSS, HAGS, Raw Mouse, Win32PrioritySeparation, MPO disable, and Privacy keys.",
            ),
            (
                PresetKind::SafeBalanced,
                "Safe & Balanced",
                "LOW RISK",
                Color32::from_rgb(20, 83, 45),
                "Minimal safe services + essential privacy, Start Bing removal, GameDVR off, Raw Mouse, and fast UI timeouts without touching core features.",
            ),
            (
                PresetKind::LowEndPc,
                "Low-End PC",
                "LIGHTWEIGHT",
                Color32::from_rgb(120, 53, 15),
                "Recommended services + disables transparency, background Store apps, telemetry, and startup delay. Automatically skips disabling Hibernation on HDDs.",
            ),
            (
                PresetKind::LowRam,
                "Low RAM",
                "MEMORY",
                Color32::from_rgb(76, 29, 149),
                "Recommended background service trimming + disables Copilot/AI, background Store apps, and transparency. Free RAM remains manual-only.",
            ),
        ];

        let mut select_only: Option<PresetKind> = None;
        let mut apply_now: Option<PresetKind> = None;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (kind, title, tag, tag_bg, desc) in cards {
                    card_frame().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.set_max_width((ui.available_width() - 250.0).max(260.0));
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(title).size(15.0).strong().color(TEXT_PRIMARY));
                                    badge(ui, tag, tag_bg, TEXT_PRIMARY);
                                });
                                ui.add_space(3.0);
                                ui.label(RichText::new(desc).size(12.0).color(TEXT_MUTED));
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.add(action_button("Apply Preset Now", ACCENT_BLUE)).clicked() {
                                    apply_now = Some(kind);
                                }
                                if ui.add(action_button("Select Only", BG_MAIN)).clicked() {
                                    select_only = Some(kind);
                                }
                            });
                        });
                    });
                    ui.add_space(6.0);
                }
            });

        if let Some(k) = select_only {
            self.select_preset(k);
            self.push_log(
                "INFO",
                "Preset selected across Services & Gaming/Registry tabs for review.".to_string(),
                ACCENT_BLUE,
            );
        }
        if let Some(k) = apply_now {
            self.apply_preset_now(k);
        }
    }

    fn draw_processes_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Process Manager").size(20.0).strong().color(TEXT_PRIMARY));
                ui.label(
                    RichText::new("Uncheck processes you want to terminate. Core OS processes are shielded.")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(action_button("Refresh", BG_CARD)).clicked() {
                    self.refresh_processes();
                }
            });
        });

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.proc_search)
                    .hint_text("Filter processes by name...")
                    .desired_width(260.0),
            );
            ui.add_space(8.0);
            if ui.add(action_button("Keep All", BG_CARD)).clicked() {
                for p in &mut self.processes {
                    p.keep = true;
                }
            }
            if ui.add(action_button("Clear Unprotected", BG_CARD)).clicked() {
                for p in &mut self.processes {
                    if !p.protected {
                        p.keep = false;
                    }
                }
            }
        });
        ui.add_space(8.0);

        let query = self.proc_search.trim().to_ascii_lowercase();
        let kept_count = self.processes.iter().filter(|p| p.keep).count();
        let kill_count = self.processes.iter().filter(|p| !p.keep && !p.protected).count();

        let list_height = (ui.available_height() - 48.0).max(120.0);
        egui::ScrollArea::vertical()
            .max_height(list_height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for proc in &mut self.processes {
                    if !query.is_empty() && !proc.key.contains(&query) {
                        continue;
                    }
                    card_frame().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.add_enabled_ui(!proc.protected, |ui| {
                                ui.checkbox(&mut proc.keep, "");
                            });
                            ui.label(RichText::new(&proc.name).strong().color(TEXT_PRIMARY));
                            if proc.count > 1 {
                                ui.label(
                                    RichText::new(format!("({}x)", proc.count))
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                );
                            }
                            if proc.protected {
                                badge(ui, "Shielded", Color32::from_rgb(30, 58, 138), TEXT_PRIMARY);
                            } else if !proc.keep {
                                badge(ui, "Will Terminate", Color32::from_rgb(127, 29, 29), TEXT_PRIMARY);
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!("{:.1} MB", proc.memory_mb))
                                        .size(12.0)
                                        .color(TEXT_MUTED),
                                );
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
            });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Keeping: {}   |   Targeted: {}", kept_count, kill_count))
                    .size(12.5)
                    .color(TEXT_MUTED),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled_ui(kill_count > 0, |ui| {
                    if ui.add(action_button("Apply Process Tweak", ACCENT_RED)).clicked() {
                        self.pending_confirm = Some(PendingConfirm::TerminateProcesses);
                    }
                });
            });
        });
    }

    fn draw_services_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Windows Services").size(20.0).strong().color(TEXT_PRIMARY));
                ui.label(
                    RichText::new("Categorized service optimizer with live SCM state, OS compatibility, and impact rating.")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(action_button("Apply & Stop Selected", ACCENT_BLUE)).clicked() && self.ensure_backup_safe() {
                    let mut audit = AuditSession::start("SERVICES_APPLY_STOP");
                    let (ok, err) = services_mgr::apply_and_stop_selected(
                        &mut self.services,
                        &mut self.backup,
                        &mut audit,
                    );
                    self.finalize_audit(audit);
                    self.push_log(
                        if err == 0 { "OK" } else { "WARN" },
                        format!("Services updated: {} ok, {} failed.", ok, err),
                        if err == 0 { STATUS_OK } else { STATUS_WARN },
                    );
                }
                if ui.add(action_button("Stop Selected", ACCENT_RED)).clicked() {
                    let mut audit = AuditSession::start("SERVICES_STOP");
                    let (ok, err) = services_mgr::stop_selected(&mut self.services, &mut audit);
                    self.finalize_audit(audit);
                    self.push_log(
                        if err == 0 { "OK" } else { "WARN" },
                        format!("Stopped {} service(s), {} failed.", ok, err),
                        if err == 0 { STATUS_OK } else { STATUS_WARN },
                    );
                }
                if ui.add(action_button("Run Selected", ACCENT_GREEN)).clicked() {
                    let mut audit = AuditSession::start("SERVICES_RUN");
                    let (ok, err) = services_mgr::run_selected(&mut self.services, &mut audit);
                    self.finalize_audit(audit);
                    self.push_log(
                        if err == 0 { "OK" } else { "WARN" },
                        format!("Started {} service(s), {} failed.", ok, err),
                        if err == 0 { STATUS_OK } else { STATUS_WARN },
                    );
                }
                if ui.add(action_button("Revert Selected", BG_CARD)).clicked() {
                    let mut audit = AuditSession::start("SERVICES_REVERT_SELECTED");
                    let (ok, err) = services_mgr::revert_selected(
                        &mut self.services,
                        &mut self.backup,
                        &mut audit,
                    );
                    self.finalize_audit(audit);
                    self.push_log(
                        if err == 0 { "OK" } else { "WARN" },
                        format!("Reverted {} service(s), {} failed.", ok, err),
                        if err == 0 { STATUS_OK } else { STATUS_WARN },
                    );
                }
            });
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui.add(action_button("Minimal", BG_CARD)).clicked() {
                services_mgr::apply_preset(&mut self.services, ServicePreset::Minimal);
                self.push_log("INFO", "Minimal service preset selected.".to_string(), ACCENT_BLUE);
            }
            if ui.add(action_button("Recommended", ACCENT_INDIGO)).clicked() {
                services_mgr::apply_preset(&mut self.services, ServicePreset::Recommended);
                self.push_log("INFO", "Recommended service preset selected.".to_string(), ACCENT_BLUE);
            }
            if ui.add(action_button("Gaming Only", BG_CARD)).clicked() {
                services_mgr::apply_preset(&mut self.services, ServicePreset::GamingOnly);
                self.push_log("INFO", "Gaming Only service preset selected.".to_string(), ACCENT_BLUE);
            }
            if ui.add(action_button("Clear", BG_CARD)).clicked() {
                for s in &mut self.services {
                    s.selected = false;
                    s.target = s.current;
                }
            }
            ui.add_space(10.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.svc_search)
                    .hint_text("Search services...")
                    .desired_width(190.0),
            );
        });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            filter_chip(ui, &mut self.svc_filter, None, "All");
            filter_chip(
                ui,
                &mut self.svc_filter,
                Some(ServiceCategory::TelemetryAndAi),
                ServiceCategory::TelemetryAndAi.label(),
            );
            filter_chip(
                ui,
                &mut self.svc_filter,
                Some(ServiceCategory::XboxAndGaming),
                ServiceCategory::XboxAndGaming.label(),
            );
            filter_chip(
                ui,
                &mut self.svc_filter,
                Some(ServiceCategory::PrintersAndScanners),
                ServiceCategory::PrintersAndScanners.label(),
            );
            filter_chip(
                ui,
                &mut self.svc_filter,
                Some(ServiceCategory::PhoneAndDevices),
                ServiceCategory::PhoneAndDevices.label(),
            );
            filter_chip(
                ui,
                &mut self.svc_filter,
                Some(ServiceCategory::NetworkAndRemote),
                ServiceCategory::NetworkAndRemote.label(),
            );
            filter_chip(
                ui,
                &mut self.svc_filter,
                Some(ServiceCategory::SystemAndEnterprise),
                ServiceCategory::SystemAndEnterprise.label(),
            );
        });
        ui.add_space(8.0);

        let query = self.svc_search.trim().to_ascii_lowercase();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for svc in &mut self.services {
                    if svc.current == StartMode::NotInstalled {
                        continue;
                    }
                    if let Some(cat) = self.svc_filter
                        && svc.category != cat {
                            continue;
                        }
                    if !query.is_empty()
                        && !svc.name.to_ascii_lowercase().contains(&query)
                        && !svc.display_name.to_ascii_lowercase().contains(&query)
                    {
                        continue;
                    }

                    card_frame().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut svc.selected, "");
                            ui.vertical(|ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(svc.display_name).strong().color(TEXT_PRIMARY));
                                    ui.label(
                                        RichText::new(format!("({})", svc.name))
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                    );
                                    let (state_bg, state_fg) = match svc.live_state {
                                        LiveState::Running => (Color32::from_rgb(20, 83, 45), STATUS_OK),
                                        LiveState::StartPending
                                        | LiveState::StopPending
                                        | LiveState::ContinuePending
                                        | LiveState::PausePending
                                        | LiveState::Paused => (Color32::from_rgb(120, 53, 15), STATUS_WARN),
                                        LiveState::Stopped => (Color32::from_rgb(51, 65, 85), TEXT_MUTED),
                                        LiveState::Unknown => (Color32::from_rgb(71, 85, 105), TEXT_MUTED),
                                    };
                                    badge(ui, svc.live_state.label(), state_bg, state_fg);
                                    badge(ui, svc.os_support.label(), Color32::from_rgb(30, 41, 59), TEXT_MUTED);
                                    let (imp_bg, imp_fg) = impact_colors(svc.impact);
                                    badge(ui, svc.impact.label(), imp_bg, imp_fg);
                                });
                                ui.label(RichText::new(svc.description).size(11.5).color(TEXT_MUTED));
                            });

                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                egui::ComboBox::from_id_salt(svc.name)
                                    .selected_text(svc.target.label())
                                    .width(118.0)
                                    .show_ui(ui, |ui| {
                                        ui.selectable_value(&mut svc.target, StartMode::Auto, "Automatic");
                                        ui.selectable_value(
                                            &mut svc.target,
                                            StartMode::DelayedAuto,
                                            "Auto (Delayed)",
                                        );
                                        ui.selectable_value(&mut svc.target, StartMode::Manual, "Manual");
                                        ui.selectable_value(&mut svc.target, StartMode::Disabled, "Disabled");
                                    });
                                ui.label(
                                    RichText::new(svc.current.label())
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                );
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
            });
    }

    fn draw_all_services_tab(&mut self, ui: &mut egui::Ui) {
        let mut batch_action: Option<(&str, Option<StartMode>, bool)> = None;

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("All System Services").size(20.0).strong().color(TEXT_PRIMARY));
                ui.label(
                    RichText::new("Full live Windows SCM service explorer.")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(action_button("Refresh SCM", BG_CARD)).clicked() {
                    self.all_services = services_mgr::enumerate_all_installed_services();
                    self.push_log("INFO", "All Services SCM list refreshed.".to_string(), ACCENT_BLUE);
                }
                if ui.add(action_button("Disable & Stop", ACCENT_RED)).clicked() {
                    batch_action = Some(("disable", Some(StartMode::Disabled), false));
                }
                if ui.add(action_button("Set Manual", ACCENT_BLUE)).clicked() {
                    batch_action = Some(("manual", Some(StartMode::Manual), false));
                }
                if ui.add(action_button("Start Selected", ACCENT_GREEN)).clicked() {
                    batch_action = Some(("start", None, true));
                }
            });
        });

        if let Some((verb, mode_opt, do_start)) = batch_action
            && (do_start || self.ensure_backup_safe())
        {
            let mut audit = AuditSession::start("ALL_SERVICES_ACTION");
            let mut ok_c = 0usize;
            let mut err_c = 0usize;
            for svc in &mut self.all_services {
                if !svc.selected {
                    continue;
                }
                if services_mgr::is_protected_service(&svc.name) && !do_start {
                    audit.push("SKIP", "ALL_SVC", &svc.name, "Protected OS service");
                    continue;
                }
                let res = if let Some(mode) = mode_opt {
                    let prev_dw = svc.start_mode.reg_dword().unwrap_or(3);
                    let prev_delayed = if svc.start_mode == StartMode::DelayedAuto { 1u32 } else { 0u32 };
                    if svc.start_mode.is_driver() {
                        audit.push("SKIP", "ALL_SVC", &svc.name, "Boot/System/Unknown driver protected");
                        continue;
                    }
                    self.backup.record_service_with_state_if_absent(
                        &svc.name,
                        prev_dw,
                        prev_delayed,
                        Some(svc.live_state.is_running()),
                    );
                    if let Err(err) = workspace::persist_backup_or_err(&self.backup) {
                        audit.push("ERR", "ALL_SVC", &svc.name, &format!("Write-ahead backup failed: {}", err));
                        continue;
                    }
                    let r = services_mgr::configure_service(
                        &svc.name,
                        mode.sc_arg().unwrap_or("demand"),
                        mode,
                    );
                    if r.is_ok()
                        && mode == StartMode::Disabled
                        && let Err(stop_err) = services_mgr::stop_service_cmd(&svc.name)
                    {
                        audit.push("WARN", "ALL_SVC", &svc.name, &format!("Stop warning: {}", stop_err));
                    }
                    r
                } else {
                    services_mgr::start_service_cmd(&svc.name)
                };
                match res {
                    Ok(()) => {
                        ok_c += 1;
                        svc.selected = false;
                        audit.push("OK", "ALL_SVC", &svc.name, verb);
                    }
                    Err(e) => {
                        err_c += 1;
                        audit.push("ERR", "ALL_SVC", &svc.name, &e);
                    }
                }
            }
            self.all_services = services_mgr::enumerate_all_installed_services();
            self.finalize_audit(audit);
            self.push_log(
                if err_c == 0 { "OK" } else { "WARN" },
                format!("All Services action: {} ok, {} failed.", ok_c, err_c),
                if err_c == 0 { STATUS_OK } else { STATUS_WARN },
            );
        }

        ui.add_space(8.0);
        ui.add(
            egui::TextEdit::singleline(&mut self.all_svc_search)
                .hint_text("Search all services by name or display name...")
                .desired_width(320.0),
        );
        ui.add_space(8.0);

        let query = self.all_svc_search.trim().to_ascii_lowercase();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut shown = 0usize;
                for svc in &mut self.all_services {
                    if !query.is_empty()
                        && !svc.name.to_ascii_lowercase().contains(&query)
                        && !svc.display_name.to_ascii_lowercase().contains(&query)
                    {
                        continue;
                    }
                    card_frame().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut svc.selected, "");
                            ui.label(RichText::new(&svc.name).strong().color(TEXT_PRIMARY));
                            ui.label(RichText::new(&svc.display_name).size(12.0).color(TEXT_MUTED));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let (bg, fg) = match svc.live_state {
                                    LiveState::Running => (Color32::from_rgb(20, 83, 45), STATUS_OK),
                                    _ => (Color32::from_rgb(51, 65, 85), TEXT_MUTED),
                                };
                                badge(ui, svc.live_state.label(), bg, fg);
                                badge(ui, svc.start_mode.label(), BG_MAIN, TEXT_MUTED);
                            });
                        });
                    });
                    ui.add_space(3.0);
                    shown += 1;
                    if query.is_empty() && shown >= 120 {
                        ui.label(
                            RichText::new("Type in the search box above to filter remaining services...")
                                .size(12.0)
                                .color(STATUS_WARN),
                        );
                        break;
                    }
                }
            });
    }

    fn draw_registry_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Gaming & Registry Tweaks").size(20.0).strong().color(TEXT_PRIMARY));
                ui.label(
                    RichText::new("Reversible performance, latency, power, and telemetry optimizations.")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(action_button("Apply Changes", ACCENT_BLUE)).clicked() && self.ensure_backup_safe() {
                    let mut audit = AuditSession::start("REGISTRY_APPLY");
                    let (ok, err) = registry_tweaks::apply_selected_tweaks(
                        &mut self.tweaks,
                        &mut self.backup,
                        &mut audit,
                    );
                    registry_tweaks::refresh_tweak_states(&mut self.tweaks);
                    self.finalize_audit(audit);
                    self.push_log(
                        if err == 0 { "OK" } else { "WARN" },
                        format!("Registry tweaks: {} applied/reverted, {} failed.", ok, err),
                        if err == 0 { STATUS_OK } else { STATUS_WARN },
                    );
                }
                if ui.add(action_button("Revert Selected", BG_CARD)).clicked() {
                    let mut audit = AuditSession::start("REGISTRY_REVERT_SELECTED");
                    let (ok, err) = registry_tweaks::revert_selected_tweaks(
                        &mut self.tweaks,
                        &mut self.backup,
                        &mut audit,
                    );
                    self.finalize_audit(audit);
                    self.push_log(
                        if err == 0 { "OK" } else { "WARN" },
                        format!("Reverted {} registry tweak(s), {} failed.", ok, err),
                        if err == 0 { STATUS_OK } else { STATUS_WARN },
                    );
                }
            });
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            filter_chip(ui, &mut self.tweak_filter, None, "All");
            filter_chip(
                ui,
                &mut self.tweak_filter,
                Some(TweakCategory::Gaming),
                TweakCategory::Gaming.label(),
            );
            filter_chip(
                ui,
                &mut self.tweak_filter,
                Some(TweakCategory::Performance),
                TweakCategory::Performance.label(),
            );
            filter_chip(
                ui,
                &mut self.tweak_filter,
                Some(TweakCategory::PrivacyAndAi),
                TweakCategory::PrivacyAndAi.label(),
            );
        });
        ui.add_space(8.0);

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for tweak in &mut self.tweaks {
                    if let Some(cat) = self.tweak_filter
                        && tweak.category != cat {
                            continue;
                        }
                    card_frame().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut tweak.selected, "");
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(tweak.title).strong().color(TEXT_PRIMARY));
                                    match tweak.state {
                                        TweakState::Applied => {
                                            badge(ui, "Active", Color32::from_rgb(21, 128, 61), TEXT_PRIMARY);
                                        }
                                        TweakState::PartiallyApplied => {
                                            badge(ui, "Partial", Color32::from_rgb(120, 53, 15), STATUS_WARN);
                                        }
                                        TweakState::Unknown => {
                                            badge(ui, "Unknown", Color32::from_rgb(127, 29, 29), STATUS_ERR);
                                        }
                                        TweakState::Default => {
                                            badge(ui, "Default", Color32::from_rgb(51, 65, 85), TEXT_MUTED);
                                        }
                                    }
                                    if tweak.requires_reboot {
                                        badge(ui, "Reboot", Color32::from_rgb(120, 53, 15), STATUS_WARN);
                                    }
                                });
                                ui.label(RichText::new(tweak.description).size(11.5).color(TEXT_MUTED));
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
            });
    }

    fn draw_debloat_clean_tab(&mut self, ui: &mut egui::Ui) {
        let mut quick_to_run: Option<QuickCleanSpec> = None;

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Debloat & Quick Clean").size(20.0).strong().color(TEXT_PRIMARY));
                ui.label(
                    RichText::new("Remove bundled Microsoft apps (Teams, To Do, Edge, Copilot) and run system cleanup.")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let selected_count = self.debloat_items.iter().filter(|d| d.selected).count();
                ui.add_enabled_ui(selected_count > 0, |ui| {
                    if ui.add(action_button("Uninstall Selected Apps", ACCENT_RED)).clicked() {
                        self.pending_confirm = Some(PendingConfirm::DebloatSelected);
                    }
                });
            });
        });

        ui.add_space(10.0);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("QUICK CLEAN & POWER").size(11.5).strong().color(TEXT_MUTED));
                    if self.clean_running
                        && let Some(active) = &self.clean_active_title {
                            badge(
                                ui,
                                &format!("Running: {}", active),
                                Color32::from_rgb(30, 58, 138),
                                TEXT_PRIMARY,
                            );
                        }
                });
                ui.add_space(6.0);
                for spec in extras::QUICK_CLEAN_ACTIONS {
                    card_frame().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(RichText::new(spec.title).strong().color(TEXT_PRIMARY));
                                ui.label(RichText::new(spec.description).size(11.5).color(TEXT_MUTED));
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let col = if spec.destructive { ACCENT_RED } else { ACCENT_BLUE };
                                let is_this_running = self.clean_running
                                    && self.clean_active_title.as_deref() == Some(spec.title);
                                let lbl = if is_this_running { "Running..." } else { spec.button_label };
                                ui.add_enabled_ui(!self.clean_running, |ui| {
                                    if ui.add(action_button(lbl, col)).clicked() {
                                        quick_to_run = Some(*spec);
                                    }
                                });
                            });
                        });
                    });
                    ui.add_space(4.0);
                }

                ui.add_space(12.0);
                ui.label(RichText::new("MICROSOFT APPS DEBLOAT").size(11.5).strong().color(TEXT_MUTED));
                ui.add_space(6.0);
                for item in &mut self.debloat_items {
                    card_frame().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut item.selected, "");
                            ui.vertical(|ui| {
                                ui.label(RichText::new(item.spec.name).strong().color(TEXT_PRIMARY));
                                ui.label(
                                    RichText::new(item.spec.description)
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                );
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
            });

        if let Some(spec) = quick_to_run {
            if spec.destructive {
                self.pending_confirm = Some(PendingConfirm::QuickClean(spec));
            } else {
                self.run_quick_clean_action(spec, ui.ctx());
            }
        }
    }

    fn run_quick_clean_action(&mut self, spec: QuickCleanSpec, ctx: &egui::Context) {
        if self.clean_running {
            self.push_log(
                "WARN",
                "Another maintenance task is already running. Please wait for it to finish.".to_string(),
                STATUS_WARN,
            );
            return;
        }

        if spec.async_heavy {
            let (tx, rx) = mpsc::channel();
            self.clean_rx = Some(rx);
            self.clean_running = true;
            self.clean_active_title = Some(spec.title.to_string());
            self.push_log(
                "INFO",
                format!("Started in background: {}...", spec.title),
                ACCENT_BLUE,
            );
            let id = spec.id;
            std::thread::spawn(move || {
                let res = extras::run_quick_clean_detached(id);
                let _ = tx.send(res);
            });
            ctx.request_repaint();
        } else {
            let res = extras::run_quick_clean_detached(spec.id);
            self.finish_quick_clean_result(res);
        }
    }

    fn finish_quick_clean_result(&mut self, res: QuickCleanDetachedResult) {
        let mut audit = AuditSession::start("QUICK_CLEAN");
        for entry in &res.audit_entries {
            audit.push(entry.status, entry.category, &entry.target, &entry.detail);
        }
        self.finalize_audit(audit);
        match res.outcome {
            Ok(msg) => {
                if res.id == QuickCleanId::UltimatePowerPlan {
                    self.power_plan = extras::current_power_plan_name();
                } else if res.id == QuickCleanId::FreeRamNow {
                    self.refresh_ram_now();
                }
                let (tag, col) = if res.status == "WARN" {
                    ("WARN", STATUS_WARN)
                } else {
                    ("OK", STATUS_OK)
                };
                self.push_log(tag, msg, col);
            }
            Err(err) => self.push_log("ERR", err, STATUS_ERR),
        }
    }

    fn poll_background_clean(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.clean_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(res) => {
                self.clean_rx = None;
                self.clean_running = false;
                self.clean_active_title = None;
                self.finish_quick_clean_result(res);
            }
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(120));
            }
            Err(TryRecvError::Disconnected) => {
                let title = self.clean_active_title.take().unwrap_or_else(|| "Quick Clean".to_string());
                self.clean_rx = None;
                self.clean_running = false;
                self.push_log(
                    "ERR",
                    format!("Background task '{}' terminated unexpectedly.", title),
                    STATUS_ERR,
                );
            }
        }
    }

    fn draw_win_updates_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Windows Updates & Tasks").size(20.0).strong().color(TEXT_PRIMARY));
                ui.label(
                    RichText::new("Snapshot services, registry, and scheduled tasks before an update and auto-restore diffs afterward.")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(action_button("Rescan", BG_CARD)).clicked() {
                    self.win_update_status = win_update::detect_and_diff();
                    self.curated_tasks = win_update::load_curated_tasks();
                }
            });
        });

        ui.add_space(10.0);

        let mut do_create_snap = false;
        let mut do_restore_snap = false;
        let mut do_delete_snap = false;

        card_frame().show(ui, |ui| {
            if let Some(path) = &self.win_update_status.found_path {
                ui.horizontal(|ui| {
                    match &self.win_update_status.health {
                        SnapshotHealth::Valid => badge(ui, "SNAPSHOT VALID", Color32::from_rgb(20, 83, 45), STATUS_OK),
                        SnapshotHealth::RestorePending(_) => badge(ui, "RESTORE PENDING", Color32::from_rgb(120, 53, 15), STATUS_WARN),
                        _ => badge(ui, "SNAPSHOT INVALID", Color32::from_rgb(127, 29, 29), STATUS_ERR),
                    }
                    ui.label(
                        RichText::new(format!("Found: {}", path.to_string_lossy()))
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                });
                ui.label(
                    RichText::new(format!(
                        "Captured at: {}   |   Detected Differences: {}",
                        self.win_update_status.created_at,
                        self.win_update_status.diffs.len()
                    ))
                    .size(12.0)
                    .color(TEXT_MUTED),
                );
                ui.add_space(8.0);

                if !self.win_update_status.health.is_valid() {
                    ui.label(
                        RichText::new(format!(
                            "Snapshot error ({}): cannot compare safely against this snapshot.",
                            self.win_update_status.health.label()
                        ))
                        .size(12.5)
                        .color(STATUS_ERR),
                    );
                    for w in &self.win_update_status.warnings {
                        ui.label(RichText::new(w).size(11.5).color(STATUS_WARN));
                    }
                    ui.add_space(6.0);
                    if ui.add(action_button("Delete Snapshot File", BG_MAIN)).clicked() {
                        do_delete_snap = true;
                    }
                } else if self.win_update_status.diffs.is_empty() {
                    ui.label(
                        RichText::new("No changes detected against your pre-update snapshot.")
                            .size(12.5)
                            .color(STATUS_OK),
                    );
                    ui.add_space(6.0);
                    if ui.add(action_button("Delete Snapshot File", BG_MAIN)).clicked() {
                        do_delete_snap = true;
                    }
                } else {
                    egui::Frame::new()
                        .fill(BG_LOG)
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .max_height(150.0)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    for d in &self.win_update_status.diffs {
                                        ui.horizontal(|ui| {
                                            badge(ui, d.category, Color32::from_rgb(30, 58, 138), TEXT_PRIMARY);
                                            ui.label(RichText::new(&d.target).size(12.0).color(TEXT_PRIMARY));
                                            ui.label(RichText::new(&d.detail).size(11.5).color(STATUS_WARN));
                                        });
                                    }
                                });
                        });
                    ui.add_space(8.0);
                    if ui.add(action_button("Restore Pre-Update State & Clean Snapshot", ACCENT_BLUE)).clicked() {
                        do_restore_snap = true;
                    }
                }
            } else {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("No pre-update snapshot found.")
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new("Before installing a Windows Update, save your services, registry keys, and tasks.")
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(action_button("Create Windows Save File", ACCENT_BLUE)).clicked() {
                            do_create_snap = true;
                        }
                    });
                });
            }
        });

        if do_create_snap {
            let mut audit = AuditSession::start("WIN_UPDATE_SNAPSHOT");
            let res = win_update::create_snapshot(&mut audit);
            self.finalize_audit(audit);
            match res {
                Ok(p) => {
                    self.win_update_status = win_update::detect_and_diff();
                    self.push_log(
                        "OK",
                        format!("Windows Update save file created: {}", p.to_string_lossy()),
                        STATUS_OK,
                    );
                }
                Err(err) => self.push_log("ERR", err, STATUS_ERR),
            }
        } else if do_restore_snap {
            let mut audit = AuditSession::start("WIN_UPDATE_RESTORE");
            let (ok, err, notes) =
                win_update::restore_snapshot_diffs(&self.win_update_status.diffs, &mut audit);
            self.finalize_audit(audit);
            for note in notes {
                self.push_log("WARN", note, STATUS_WARN);
            }
            self.win_update_status = win_update::detect_and_diff();
            services_mgr::refresh_services(&mut self.services);
            registry_tweaks::refresh_tweak_states(&mut self.tweaks);
            self.curated_tasks = win_update::load_curated_tasks();
            self.push_log(
                if err == 0 { "OK" } else { "WARN" },
                format!("Pre-update restore finished: {} restored, {} skipped/failed.", ok, err),
                if err == 0 { STATUS_OK } else { STATUS_WARN },
            );
        } else if do_delete_snap {
            match win_update::delete_snapshot_file() {
                Ok(()) => {
                    self.win_update_status = win_update::detect_and_diff();
                    self.push_log("INFO", "Snapshot file deleted.".to_string(), ACCENT_BLUE);
                }
                Err(err) => self.push_log("ERR", err, STATUS_ERR),
            }
        }

        ui.add_space(12.0);
        ui.label(RichText::new("TELEMETRY & BACKGROUND SCHEDULED TASKS").size(11.5).strong().color(TEXT_MUTED));
        ui.add_space(6.0);

        let mut task_toggle: Option<(&'static str, bool)> = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for task in &self.curated_tasks {
                    card_frame().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(task.name).strong().color(TEXT_PRIMARY));
                                    if !task.query_ok {
                                        badge(ui, "Query Error", Color32::from_rgb(127, 29, 29), STATUS_ERR);
                                    } else if !task.exists {
                                        badge(ui, "Missing", Color32::from_rgb(51, 65, 85), TEXT_MUTED);
                                    } else if task.enabled {
                                        badge(ui, "Enabled", Color32::from_rgb(120, 53, 15), STATUS_WARN);
                                    } else {
                                        badge(ui, "Disabled", Color32::from_rgb(20, 83, 45), STATUS_OK);
                                    }
                                });
                                ui.label(RichText::new(task.description).size(11.5).color(TEXT_MUTED));
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let label = if task.enabled { "Disable" } else { "Enable" };
                                let col = if task.enabled { ACCENT_RED } else { ACCENT_GREEN };
                                if ui.add_enabled(task.exists, action_button(label, col)).clicked() {
                                    task_toggle = Some((task.full_path, !task.enabled));
                                }
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
            });

        if let Some((path, enable)) = task_toggle {
            let mut audit = AuditSession::start("SCHEDULED_TASK");
            let res = win_update::set_task_enabled(path, enable, &mut audit);
            self.finalize_audit(audit);
            match res {
                Ok(()) => {
                    self.curated_tasks = win_update::load_curated_tasks();
                    self.push_log(
                        "OK",
                        format!("Task {} {}", path, if enable { "enabled" } else { "disabled" }),
                        STATUS_OK,
                    );
                }
                Err(err) => self.push_log("ERR", err, STATUS_ERR),
            }
        }
    }

    fn draw_benchmark_tab(&mut self, ui: &mut egui::Ui) {
        if let Some(rx) = &self.bench_rx {
            match rx.try_recv() {
                Ok(suite) => {
                    self.hw_info = suite.hardware.clone();
                    match benchmark::save_benchmark_report(&suite, self.baseline_bench.as_ref()) {
                        Ok(p) => self.push_log(
                            "OK",
                            format!(
                                "Benchmark complete ({} pts). Report saved: {}",
                                suite.overall_score,
                                p.to_string_lossy()
                            ),
                            STATUS_OK,
                        ),
                        Err(e) => self.push_log("ERR", format!("Report error: {}", e), STATUS_ERR),
                    }
                    self.latest_bench = Some(suite);
                    self.bench_rx = None;
                    self.bench_running = false;
                }
                Err(TryRecvError::Empty) => {
                    ui.ctx().request_repaint_after(Duration::from_millis(120));
                }
                Err(TryRecvError::Disconnected) => {
                    self.bench_rx = None;
                    self.bench_running = false;
                    self.push_log(
                        "ERR",
                        "Benchmark worker terminated unexpectedly.".to_string(),
                        STATUS_ERR,
                    );
                }
            }
        }

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Hardware & Performance Benchmark")
                            .size(20.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    if let Some(s) = &self.latest_bench {
                        let diff = self
                            .baseline_bench
                            .as_ref()
                            .map(|b| format!(" ({:+} pts)", s.overall_score as i64 - b.overall_score as i64))
                            .unwrap_or_default();
                        badge(
                            ui,
                            &format!("Score: {} pts{}", s.overall_score, diff),
                            Color32::from_rgb(30, 58, 138),
                            TEXT_PRIMARY,
                        );
                    }
                });
                ui.label(
                    RichText::new("Pinned CPU, DRAM pointer-chase latency, OS thread wakeup, 4K disk I/O, and OpenGL frame pacing.")
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled_ui(!self.bench_running, |ui| {
                    let lbl = if self.bench_running { "Running..." } else { "Run Full Benchmark" };
                    if ui.add(action_button(lbl, ACCENT_BLUE)).clicked() {
                        let (tx, rx) = mpsc::channel();
                        self.bench_rx = Some(rx);
                        self.bench_running = true;
                        self.push_log(
                            "INFO",
                            "Running Pro Benchmark suite (CPU, DRAM ns, Wakeup, 4K Disk, OpenGL)...".to_string(),
                            ACCENT_BLUE,
                        );
                        std::thread::spawn(move || {
                            let suite = benchmark::run_full_suite();
                            let _ = tx.send(suite);
                        });
                    }
                });
                if ui.add(action_button("Save as Baseline", BG_CARD)).clicked() {
                    if let Some(s) = &self.latest_bench {
                        self.baseline_bench = Some(s.clone());
                        self.push_log(
                            "OK",
                            format!("Baseline locked ({} | {} pts)", s.timestamp, s.overall_score),
                            STATUS_OK,
                        );
                    } else {
                        self.push_log(
                            "WARN",
                            "Run Full Benchmark before saving a baseline.".to_string(),
                            STATUS_WARN,
                        );
                    }
                }
                if ui.add(action_button("Refresh HW", BG_CARD)).clicked() {
                    self.hw_info = benchmark::inspect_hardware();
                }
            });
        });

        ui.add_space(10.0);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.columns(2, |cols| {
                    card_frame().show(&mut cols[0], |ui| {
                        ui.label(RichText::new("CPU & MEMORY").size(12.0).strong().color(ACCENT_BLUE));
                        ui.add_space(4.0);
                        metric_row(ui, "Processor", &self.hw_info.cpu_name);
                        metric_row(ui, "Logical Threads", &self.hw_info.logical_cores.to_string());
                        metric_row(
                            ui,
                            "Physical RAM",
                            &format!(
                                "{:.0} / {:.0} MB ({}%)",
                                self.hw_info.ram_used_mb,
                                self.hw_info.ram_total_mb,
                                self.hw_info.ram_percent
                            ),
                        );
                        if let Some(s) = &self.latest_bench {
                            let cpu_diff = self
                                .baseline_bench
                                .as_ref()
                                .map(|b| {
                                    format!(
                                        " ({:+} / {:+})",
                                        s.cpu.single_score as i64 - b.cpu.single_score as i64,
                                        s.cpu.multi_score as i64 - b.cpu.multi_score as i64
                                    )
                                })
                                .unwrap_or_default();
                            metric_row(
                                ui,
                                "CPU Single / Multi",
                                &format!("{} / {} pts{}", s.cpu.single_score, s.cpu.multi_score, cpu_diff),
                            );
                            let ram_diff = self
                                .baseline_bench
                                .as_ref()
                                .map(|b| format!(" ({:+.2} GB/s)", s.ram.bandwidth_gbps - b.ram.bandwidth_gbps))
                                .unwrap_or_default();
                            metric_row(
                                ui,
                                "RAM Bandwidth",
                                &format!("{:.2} GB/s{}", s.ram.bandwidth_gbps, ram_diff),
                            );
                            let lat_diff = self
                                .baseline_bench
                                .as_ref()
                                .map(|b| format!(" ({:+.1} ns)", s.ram.ram_latency_ns - b.ram.ram_latency_ns))
                                .unwrap_or_default();
                            metric_row(
                                ui,
                                "L1 / DRAM Latency",
                                &format!(
                                    "{:.2} ns / {:.1} ns{}",
                                    s.ram.l1_latency_ns, s.ram.ram_latency_ns, lat_diff
                                ),
                            );
                        }
                    });

                    card_frame().show(&mut cols[1], |ui| {
                        ui.label(RichText::new("KERNEL LATENCY & 4K DISK").size(12.0).strong().color(STATUS_WARN));
                        ui.add_space(4.0);
                        metric_row(
                            ui,
                            "Timer Resolution",
                            &format!("{:.3} ms", self.hw_info.timer_res_ms),
                        );
                        if let Some(s) = &self.latest_bench {
                            metric_row(
                                ui,
                                "Sleep Jitter P50 / P99",
                                &format!("{:.1} / {:.1} us", s.latency.p50_us, s.latency.p99_us),
                            );
                            let wake_diff = self
                                .baseline_bench
                                .as_ref()
                                .map(|b| format!(" ({:+.1} us)", s.latency.wakeup_p99_us - b.latency.wakeup_p99_us))
                                .unwrap_or_default();
                            metric_row(
                                ui,
                                "Thread Wakeup P50 / P99",
                                &format!(
                                    "{:.1} / {:.1} us{}",
                                    s.latency.wakeup_p50_us, s.latency.wakeup_p99_us, wake_diff
                                ),
                            );
                            metric_row(
                                ui,
                                "Latency Rating",
                                &format!("{} ({} pts)", s.latency.rating, s.latency.score),
                            );
                            metric_row(
                                ui,
                                "4K Disk Read / Write",
                                &format!(
                                    "{:.1} / {:.1} MB/s ({} pts)",
                                    s.disk.rand_read_mbps, s.disk.rand_write_mbps, s.disk.score
                                ),
                            );
                        } else {
                            metric_row(ui, "Wakeup & 4K Disk", "Run Full Benchmark");
                        }
                    });
                });

                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    ui.label(RichText::new("GPU, DISPLAY & GRAPHICS APIS").size(12.0).strong().color(STATUS_OK));
                    ui.add_space(4.0);
                    metric_row(
                        ui,
                        "GPU Adapter",
                        &format!(
                            "{} (Driver: {}, VRAM: {} MB)",
                            self.hw_info.gpu_name, self.hw_info.gpu_driver, self.hw_info.gpu_vram_mb
                        ),
                    );
                    metric_row(
                        ui,
                        "Display",
                        &format!(
                            "{}x{} @ {} Hz",
                            self.hw_info.display_width,
                            self.hw_info.display_height,
                            self.hw_info.refresh_hz
                        ),
                    );
                    metric_row(ui, "DirectX", &self.hw_info.directx);
                    metric_row(
                        ui,
                        "OpenGL",
                        &format!(
                            "[{}] {} ({})",
                            if self.hw_info.opengl_supported { "OK" } else { "NO" },
                            self.hw_info.opengl_version,
                            self.hw_info.opengl_renderer
                        ),
                    );
                    metric_row(
                        ui,
                        "Vulkan",
                        &format!(
                            "[{}] {} ({})",
                            if self.hw_info.vulkan_supported { "OK" } else { "NO" },
                            self.hw_info.vulkan_version,
                            self.hw_info.vulkan_device
                        ),
                    );
                    if let Some(s) = &self.latest_bench {
                        if let Some(err) = &s.gpu.error {
                            metric_row(ui, "GPU Benchmark", err);
                        } else {
                            let gpu_diff = self
                                .baseline_bench
                                .as_ref()
                                .map(|b| format!(" ({:+} pts)", s.gpu.score as i64 - b.gpu.score as i64))
                                .unwrap_or_default();
                            metric_row(ui, "GPU Backend", &s.gpu.backend);
                            metric_row(
                                ui,
                                "Frame Pacing",
                                &format!(
                                    "{:.1} Avg | {:.1} 1% Low | {:.1} 0.1% Low | {:.2} ms P99 | {} pts{}",
                                    s.gpu.avg_fps,
                                    s.gpu.one_percent_low,
                                    s.gpu.zero_one_percent_low,
                                    s.gpu.p99_frametime_ms,
                                    s.gpu.score,
                                    gpu_diff
                                ),
                            );
                        }
                    }
                });
            });
    }

    fn draw_confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(confirm) = self.pending_confirm.clone() else {
            return;
        };

        let (title, body, confirm_label) = match &confirm {
            PendingConfirm::TerminateProcesses => (
                "Confirm Process Termination",
                "All unchecked, non-shielded processes will be terminated immediately. Continue?"
                    .to_string(),
                "Terminate",
            ),
            PendingConfirm::DebloatSelected => (
                "Confirm App Removal",
                "Selected Microsoft / UWP apps will be uninstalled for all users. Continue?"
                    .to_string(),
                "Uninstall",
            ),
            PendingConfirm::QuickClean(spec) => (
                spec.title,
                format!("Run \"{}\"? {}", spec.title, spec.description),
                spec.button_label,
            ),
            PendingConfirm::RestoreAllBackup => (
                "Restore All Backup",
                "Revert all backed-up services and registry keys to their pre-tweak values?"
                    .to_string(),
                "Restore All",
            ),
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(
                egui::Frame::new()
                    .fill(BG_CARD)
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(18))
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.set_max_width(360.0);
                ui.label(RichText::new(body).size(13.0).color(TEXT_PRIMARY));
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(action_button(confirm_label, ACCENT_RED)).clicked() {
                            self.pending_confirm = None;
                            match confirm {
                                PendingConfirm::TerminateProcesses => {
                                    self.execute_process_termination();
                                }
                                PendingConfirm::DebloatSelected => {
                                    let mut audit = AuditSession::start("DEBLOAT_APPS");
                                    let (ok, err) = extras::remove_selected_debloat(
                                        &mut self.debloat_items,
                                        &mut audit,
                                    );
                                    self.finalize_audit(audit);
                                    self.push_log(
                                        if err == 0 { "OK" } else { "WARN" },
                                        format!("Debloat: {} removed, {} failed.", ok, err),
                                        if err == 0 { STATUS_OK } else { STATUS_WARN },
                                    );
                                }
                                PendingConfirm::QuickClean(spec) => {
                                    self.run_quick_clean_action(spec, ctx);
                                }
                                PendingConfirm::RestoreAllBackup => {
                                    self.execute_restore_all();
                                }
                            }
                        }
                        ui.add_space(8.0);
                        if ui.add(action_button("Cancel", BG_MAIN)).clicked() {
                            self.pending_confirm = None;
                        }
                    });
                });
            });
    }
}

impl eframe::App for SudoTweakApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.clean_running && ui.ctx().input(|i| i.viewport().close_requested()) {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.push_log(
                "WARN",
                "Cannot close window while cleanup is running (protecting Windows Update services).".to_string(),
                STATUS_WARN,
            );
        }
        self.poll_background_clean(ui.ctx());
        self.draw_sidebar(ui);
        self.draw_log_drawer(ui);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG_MAIN)
                    .inner_margin(Margin::same(18)),
            )
            .show(ui, |ui| match self.tab {
                ActiveTab::Presets => self.draw_presets_tab(ui),
                ActiveTab::Processes => self.draw_processes_tab(ui),
                ActiveTab::Services => self.draw_services_tab(ui),
                ActiveTab::AllServices => self.draw_all_services_tab(ui),
                ActiveTab::Registry => self.draw_registry_tab(ui),
                ActiveTab::DebloatClean => self.draw_debloat_clean_tab(ui),
                ActiveTab::WinUpdates => self.draw_win_updates_tab(ui),
                ActiveTab::Benchmark => self.draw_benchmark_tab(ui),
            });

        self.draw_confirm_dialog(ui.ctx());
    }
}

fn configure_visuals(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_MAIN;
    visuals.window_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.inactive.bg_fill = BG_CARD;
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(44, 52, 68);
    visuals.widgets.active.bg_fill = ACCENT_BLUE;
    visuals.selection.bg_fill = ACCENT_BLUE;
    ctx.set_visuals(visuals);
}

fn load_logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let img = image::load_from_memory(LOGO_BYTES).ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_img = egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture("sudo_tweak_logo", color_img, egui::TextureOptions::LINEAR))
}

fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_CARD)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 9))
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
}

fn action_button(label: &str, fill: Color32) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).size(12.0).strong().color(Color32::WHITE))
        .fill(fill)
        .corner_radius(CornerRadius::same(6))
        .min_size(Vec2::new(0.0, 28.0))
}

fn badge(ui: &mut egui::Ui, text: &str, fill: Color32, text_color: Color32) {
    egui::Frame::new()
        .fill(fill)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.5).strong().color(text_color));
        });
}

fn impact_colors(impact: ImpactLevel) -> (Color32, Color32) {
    match impact {
        ImpactLevel::Low => (Color32::from_rgb(20, 83, 45), STATUS_OK),
        ImpactLevel::Mid => (Color32::from_rgb(30, 58, 138), TEXT_PRIMARY),
        ImpactLevel::High => (Color32::from_rgb(120, 53, 15), STATUS_WARN),
        ImpactLevel::VeryHigh => (Color32::from_rgb(127, 29, 29), STATUS_ERR),
    }
}

fn metric_row(ui: &mut egui::Ui, title: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).size(12.0).color(TEXT_MUTED));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(RichText::new(value).size(12.0).strong().color(TEXT_PRIMARY));
        });
    });
}

fn filter_chip<T: PartialEq + Copy>(
    ui: &mut egui::Ui,
    current: &mut Option<T>,
    value: Option<T>,
    label: &str,
) {
    let active = *current == value;
    let fill = if active { ACCENT_BLUE } else { BG_CARD };
    let btn = egui::Button::new(RichText::new(label).size(11.5).color(Color32::WHITE))
        .fill(fill)
        .corner_radius(CornerRadius::same(6));
    if ui.add(btn).clicked() {
        *current = value;
    }
}

#[cfg(windows)]
fn is_process_elevated() -> bool {
    use std::ffi::c_void;
    use std::mem::transmute;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

    unsafe {
        let k32 = LoadLibraryA(c"kernel32.dll".as_ptr().cast::<u8>());
        let adv = LoadLibraryA(c"advapi32.dll".as_ptr().cast::<u8>());
        if k32.is_null() || adv.is_null() {
            if !k32.is_null() {
                FreeLibrary(k32);
            }
            if !adv.is_null() {
                FreeLibrary(adv);
            }
            return false;
        }

        let res = (|| -> bool {
            let Some(p_proc) = GetProcAddress(k32, c"GetCurrentProcess".as_ptr().cast::<u8>()) else {
                return false;
            };
            let Some(p_close) = GetProcAddress(k32, c"CloseHandle".as_ptr().cast::<u8>()) else {
                return false;
            };
            let Some(p_open) = GetProcAddress(adv, c"OpenProcessToken".as_ptr().cast::<u8>()) else {
                return false;
            };
            let Some(p_info) = GetProcAddress(adv, c"GetTokenInformation".as_ptr().cast::<u8>()) else {
                return false;
            };

            let get_proc: unsafe extern "system" fn() -> *mut c_void = transmute(p_proc);
            let close_handle: unsafe extern "system" fn(*mut c_void) -> i32 = transmute(p_close);
            let open_tok: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 =
                transmute(p_open);
            let get_info: unsafe extern "system" fn(
                *mut c_void,
                u32,
                *mut c_void,
                u32,
                *mut u32,
            ) -> i32 = transmute(p_info);

            let mut tok: *mut c_void = std::ptr::null_mut();
            if open_tok(get_proc(), 0x0008, &mut tok) == 0 || tok.is_null() {
                return false;
            }
            let mut elevation: u32 = 0;
            let mut ret_len: u32 = 0;
            let ok = get_info(
                tok,
                20,
                &mut elevation as *mut u32 as *mut c_void,
                std::mem::size_of::<u32>() as u32,
                &mut ret_len,
            );
            close_handle(tok);
            ok != 0 && elevation != 0
        })();

        FreeLibrary(adv);
        FreeLibrary(k32);
        res
    }
}

#[cfg(not(windows))]
fn is_process_elevated() -> bool {
    false
}