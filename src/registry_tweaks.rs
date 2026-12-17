use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::ErrorKind;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_BINARY, REG_DWORD,
    REG_DWORD_BIG_ENDIAN, REG_EXPAND_SZ, REG_FULL_RESOURCE_DESCRIPTOR, REG_LINK, REG_MULTI_SZ,
    REG_NONE, REG_QWORD, REG_RESOURCE_LIST, REG_RESOURCE_REQUIREMENTS_LIST, REG_SZ,
};
use winreg::{RegKey, RegValue};

use crate::workspace::{AuditSession, BackupStore, RegBackup};

const TCPIP_INTERFACES_PATH: &str =
    "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TweakCategory {
    Gaming,
    Performance,
    PrivacyAndAi,
}

impl TweakCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::Gaming => "Gaming & Latency",
            Self::Performance => "System & Power",
            Self::PrivacyAndAi => "Privacy, Telemetry & AI",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TweakState {
    Default,
    Applied,
    PartiallyApplied,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hive {
    Hkcu,
    Hklm,
}

impl Hive {
    fn as_str(self) -> &'static str {
        match self {
            Self::Hkcu => "HKCU",
            Self::Hklm => "HKLM",
        }
    }

    fn from_str_strict(s: &str) -> Result<Self, String> {
        match s {
            "HKCU" => Ok(Self::Hkcu),
            "HKLM" => Ok(Self::Hklm),
            other => Err(format!("Invalid registry hive '{}'", other)),
        }
    }

    fn open_predef(self) -> RegKey {
        match self {
            Self::Hkcu => RegKey::predef(HKEY_CURRENT_USER),
            Self::Hklm => RegKey::predef(HKEY_LOCAL_MACHINE),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RegVal {
    Dword(u32),
    Sz(&'static str),
}

#[derive(Clone, Copy, Debug)]
struct RegEntry {
    hive: Hive,
    path: &'static str,
    name: &'static str,
    apply: RegVal,
}

#[derive(Clone, Debug)]
struct DynamicRegEntry {
    hive: Hive,
    path: String,
    name: String,
    apply: RegVal,
}

struct TweakSpec {
    id: &'static str,
    title: &'static str,
    description: &'static str,
    category: TweakCategory,
    requires_reboot: bool,
    entries: &'static [RegEntry],
    dynamic_nagle: bool,
}

#[derive(Clone, Debug)]
pub struct RegistryTweak {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub category: TweakCategory,
    pub requires_reboot: bool,
    pub applied: bool,
    pub state: TweakState,
    pub selected: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrackedRegSnapshot {
    pub tweak_title: String,
    pub hive: String,
    pub path: String,
    pub name: String,
    pub existed: bool,
    pub val_type: String,
    pub value: String,
}

const TWEAK_CATALOG: &[TweakSpec] = &[
    TweakSpec {
        id: "disable_gamedvr",
        title: "Disable GameDVR & Capture",
        description: "Stops background game recording and Game Bar capture hooks.",
        category: TweakCategory::Gaming,
        requires_reboot: false,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR",
                name: "AppCaptureEnabled",
                apply: RegVal::Dword(0),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "System\\GameConfigStore",
                name: "GameDVR_Enabled",
                apply: RegVal::Dword(0),
            },
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Policies\\Microsoft\\Windows\\GameDVR",
                name: "AllowGameDVR",
                apply: RegVal::Dword(0),
            },
        ],
    },
    TweakSpec {
        id: "mmcss_gaming",
        title: "MMCSS Gaming & Network Priority",
        description: "Sets SystemResponsiveness=10, NetworkThrottlingIndex=0xFFFFFFFF, and Games task GPU/CPU priority (Windows clamps values <10).",
        category: TweakCategory::Gaming,
        requires_reboot: true,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile",
                name: "SystemResponsiveness",
                apply: RegVal::Dword(10),
            },
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile",
                name: "NetworkThrottlingIndex",
                apply: RegVal::Dword(0xFFFF_FFFF),
            },
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games",
                name: "GPU Priority",
                apply: RegVal::Dword(8),
            },
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games",
                name: "Priority",
                apply: RegVal::Dword(6),
            },
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games",
                name: "Scheduling Category",
                apply: RegVal::Sz("High"),
            },
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games",
                name: "SFIO Priority",
                apply: RegVal::Sz("High"),
            },
        ],
    },
    TweakSpec {
        id: "disable_nagle",
        title: "Disable Nagle's Algorithm (TCPNoDelay)",
        description: "Sets TcpAckFrequency=1 and TCPNoDelay=1 on active TCP/IP network interfaces to reduce small-packet buffering delay.",
        category: TweakCategory::Gaming,
        requires_reboot: true,
        dynamic_nagle: true,
        entries: &[],
    },
    TweakSpec {
        id: "hags_enable",
        title: "Hardware-Accelerated GPU Scheduling (HAGS)",
        description: "Requests GPU hardware scheduling (HwSchMode=2) on supported WDDM 2.7+ drivers.",
        category: TweakCategory::Gaming,
        requires_reboot: true,
        dynamic_nagle: false,
        entries: &[RegEntry {
            hive: Hive::Hklm,
            path: "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers",
            name: "HwSchMode",
            apply: RegVal::Dword(2),
        }],
    },
    TweakSpec {
        id: "disable_fso",
        title: "Disable Fullscreen Optimizations",
        description: "Sets global GameConfigStore FSE flags to prefer classic fullscreen presentation.",
        category: TweakCategory::Gaming,
        requires_reboot: false,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hkcu,
                path: "System\\GameConfigStore",
                name: "GameDVR_FSEBehaviorMode",
                apply: RegVal::Dword(2),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "System\\GameConfigStore",
                name: "GameDVR_HonorUserFSEBehaviorMode",
                apply: RegVal::Dword(1),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "System\\GameConfigStore",
                name: "GameDVR_DXGIHonorFSEWindowsCompatible",
                apply: RegVal::Dword(1),
            },
        ],
    },
    TweakSpec {
        id: "mouse_raw",
        title: "Disable Mouse Acceleration",
        description: "Turns off Enhance Pointer Precision for 1:1 linear mouse tracking.",
        category: TweakCategory::Gaming,
        requires_reboot: true,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hkcu,
                path: "Control Panel\\Mouse",
                name: "MouseSpeed",
                apply: RegVal::Sz("0"),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Control Panel\\Mouse",
                name: "MouseThreshold1",
                apply: RegVal::Sz("0"),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Control Panel\\Mouse",
                name: "MouseThreshold2",
                apply: RegVal::Sz("0"),
            },
        ],
    },
    TweakSpec {
        id: "win32_priority_sep",
        title: "Foreground CPU Quantum Boost (Win32PrioritySeparation)",
        description: "Sets Win32PrioritySeparation to 0x26 (short variable quantum with foreground boost).",
        category: TweakCategory::Gaming,
        requires_reboot: true,
        dynamic_nagle: false,
        entries: &[RegEntry {
            hive: Hive::Hklm,
            path: "SYSTEM\\CurrentControlSet\\Control\\PriorityControl",
            name: "Win32PrioritySeparation",
            apply: RegVal::Dword(0x26),
        }],
    },
    TweakSpec {
        id: "disable_mpo",
        title: "Disable DWM Multi-Plane Overlay (MPO)",
        description: "Sets OverlayTestMode=5 to disable Multi-Plane Overlay; useful if experiencing DX12/Alt-Tab flicker.",
        category: TweakCategory::Gaming,
        requires_reboot: true,
        dynamic_nagle: false,
        entries: &[RegEntry {
            hive: Hive::Hklm,
            path: "SOFTWARE\\Microsoft\\Windows\\Dwm",
            name: "OverlayTestMode",
            apply: RegVal::Dword(5),
        }],
    },
    TweakSpec {
        id: "disable_gamebar_tips",
        title: "Disable Game Bar Popups & Controller Hook",
        description: "Prevents Game Bar startup hints and Xbox button overlay interruptions.",
        category: TweakCategory::Gaming,
        requires_reboot: false,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Microsoft\\GameBar",
                name: "ShowStartupPanel",
                apply: RegVal::Dword(0),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Microsoft\\GameBar",
                name: "UseNexusForGameBarEnabled",
                apply: RegVal::Dword(0),
            },
        ],
    },
    TweakSpec {
        id: "disable_power_throttling",
        title: "Disable CPU Power Throttling",
        description: "Disables Windows Power Throttling policy (PowerThrottlingOff=1) for consistent CPU clocks.",
        category: TweakCategory::Performance,
        requires_reboot: true,
        dynamic_nagle: false,
        entries: &[RegEntry {
            hive: Hive::Hklm,
            path: "SYSTEM\\CurrentControlSet\\Control\\Power\\PowerThrottling",
            name: "PowerThrottlingOff",
            apply: RegVal::Dword(1),
        }],
    },
    TweakSpec {
        id: "disable_bg_apps",
        title: "Disable Background Store Apps",
        description: "Stops UWP and Microsoft Store apps from running silently in the background.",
        category: TweakCategory::Performance,
        requires_reboot: false,
        dynamic_nagle: false,
        entries: &[RegEntry {
            hive: Hive::Hkcu,
            path: "Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications",
            name: "GlobalUserDisabled",
            apply: RegVal::Dword(1),
        }],
    },
    TweakSpec {
        id: "ntfs_last_access",
        title: "Disable NTFS Last Access Timestamp",
        description: "Eliminates unnecessary metadata disk writes whenever files are read.",
        category: TweakCategory::Performance,
        requires_reboot: true,
        dynamic_nagle: false,
        entries: &[RegEntry {
            hive: Hive::Hklm,
            path: "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
            name: "NtfsDisableLastAccessUpdate",
            apply: RegVal::Dword(1),
        }],
    },
    TweakSpec {
        id: "fast_ui_timeouts",
        title: "Faster Menu & Shutdown Timeouts",
        description: "Reduces MenuShowDelay/HungAppTimeout and enables AutoEndTasks (warning: AutoEndTasks force-closes hung apps on logoff without saving).",
        category: TweakCategory::Performance,
        requires_reboot: false,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hkcu,
                path: "Control Panel\\Desktop",
                name: "MenuShowDelay",
                apply: RegVal::Sz("0"),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Control Panel\\Desktop",
                name: "HungAppTimeout",
                apply: RegVal::Sz("1000"),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Control Panel\\Desktop",
                name: "WaitToKillAppTimeout",
                apply: RegVal::Sz("2000"),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Control Panel\\Desktop",
                name: "AutoEndTasks",
                apply: RegVal::Sz("1"),
            },
        ],
    },
    TweakSpec {
        id: "disable_startup_delay",
        title: "Remove Startup App Launch Delay",
        description: "Removes the artificial 10-second Explorer delay for autostart desktop apps.",
        category: TweakCategory::Performance,
        requires_reboot: true,
        dynamic_nagle: false,
        entries: &[RegEntry {
            hive: Hive::Hkcu,
            path: "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Serialize",
            name: "StartupDelayInMSec",
            apply: RegVal::Dword(0),
        }],
    },
    TweakSpec {
        id: "disable_transparency",
        title: "Disable Windows Transparency Effects",
        description: "Turns off Acrylic/Mica blur compositing to reduce DWM GPU overhead.",
        category: TweakCategory::Performance,
        requires_reboot: false,
        dynamic_nagle: false,
        entries: &[RegEntry {
            hive: Hive::Hkcu,
            path: "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            name: "EnableTransparency",
            apply: RegVal::Dword(0),
        }],
    },
    TweakSpec {
        id: "disable_hibernation_reg",
        title: "Disable Hibernation (Registry)",
        description: "Disables HibernateEnabled via Registry (also disables Windows Fast Startup).",
        category: TweakCategory::Performance,
        requires_reboot: true,
        dynamic_nagle: false,
        entries: &[RegEntry {
            hive: Hive::Hklm,
            path: "SYSTEM\\CurrentControlSet\\Control\\Power",
            name: "HibernateEnabled",
            apply: RegVal::Dword(0),
        }],
    },
    TweakSpec {
        id: "disable_telemetry",
        title: "Disable Windows Telemetry Policy",
        description: "Sets AllowTelemetry=0 (full Security level requires Enterprise/Education/Server; Home/Pro fall back to Required=1).",
        category: TweakCategory::PrivacyAndAi,
        requires_reboot: true,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection",
                name: "AllowTelemetry",
                apply: RegVal::Dword(0),
            },
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\DataCollection",
                name: "AllowTelemetry",
                apply: RegVal::Dword(0),
            },
        ],
    },
    TweakSpec {
        id: "disable_copilot_recall",
        title: "Disable Windows Copilot & Recall",
        description: "Turns off Windows Copilot sidebar and AI Recall snapshot capture policies.",
        category: TweakCategory::PrivacyAndAi,
        requires_reboot: true,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Policies\\Microsoft\\Windows\\WindowsCopilot",
                name: "TurnOffWindowsCopilot",
                apply: RegVal::Dword(1),
            },
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI",
                name: "DisableAIDataAnalysis",
                apply: RegVal::Dword(1),
            },
        ],
    },
    TweakSpec {
        id: "disable_start_bing",
        title: "Disable Bing Search in Start Menu",
        description: "Keeps Start Menu search local and removes cloud Bing web suggestions.",
        category: TweakCategory::PrivacyAndAi,
        requires_reboot: false,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Policies\\Microsoft\\Windows\\Explorer",
                name: "DisableSearchBoxSuggestions",
                apply: RegVal::Dword(1),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Microsoft\\Windows\\CurrentVersion\\Search",
                name: "BingSearchEnabled",
                apply: RegVal::Dword(0),
            },
        ],
    },
    TweakSpec {
        id: "disable_consumer_features",
        title: "Block Auto-Installed Store Ads",
        description: "Prevents Windows from silently installing promoted consumer apps.",
        category: TweakCategory::PrivacyAndAi,
        requires_reboot: false,
        dynamic_nagle: false,
        entries: &[RegEntry {
            hive: Hive::Hklm,
            path: "SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent",
            name: "DisableWindowsConsumerFeatures",
            apply: RegVal::Dword(1),
        }],
    },
    TweakSpec {
        id: "disable_activity_tailored",
        title: "Disable Activity History & Tailored Ads",
        description: "Stops Advertising ID tracking, activity upload, and tailored diagnostics.",
        category: TweakCategory::PrivacyAndAi,
        requires_reboot: false,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Policies\\Microsoft\\Windows\\System",
                name: "EnableActivityFeed",
                apply: RegVal::Dword(0),
            },
            RegEntry {
                hive: Hive::Hklm,
                path: "SOFTWARE\\Policies\\Microsoft\\Windows\\System",
                name: "PublishUserActivities",
                apply: RegVal::Dword(0),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo",
                name: "Enabled",
                apply: RegVal::Dword(0),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Microsoft\\Windows\\CurrentVersion\\Privacy",
                name: "TailoredExperiencesWithDiagnosticDataEnabled",
                apply: RegVal::Dword(0),
            },
        ],
    },
    TweakSpec {
        id: "disable_feedback_tracking",
        title: "Disable Feedback Prompts & App Launch Tracking",
        description: "Silences Windows feedback popups and Start Menu app launch tracking.",
        category: TweakCategory::PrivacyAndAi,
        requires_reboot: false,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Microsoft\\Siuf\\Rules",
                name: "NumberOfSIUFInPeriod",
                apply: RegVal::Dword(0),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
                name: "Start_TrackProgs",
                apply: RegVal::Dword(0),
            },
        ],
    },
    TweakSpec {
        id: "disable_cdm_suggestions",
        title: "Disable Start, Lockscreen & Settings Suggestions",
        description: "Turns off ContentDeliveryManager ads and suggested content across Windows.",
        category: TweakCategory::PrivacyAndAi,
        requires_reboot: false,
        dynamic_nagle: false,
        entries: &[
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager",
                name: "SubscribedContent-338388Enabled",
                apply: RegVal::Dword(0),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager",
                name: "SubscribedContent-338389Enabled",
                apply: RegVal::Dword(0),
            },
            RegEntry {
                hive: Hive::Hkcu,
                path: "Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager",
                name: "SubscribedContent-353698Enabled",
                apply: RegVal::Dword(0),
            },
        ],
    },
];

pub fn load_tweaks() -> Vec<RegistryTweak> {
    TWEAK_CATALOG
        .iter()
        .map(|spec| {
            let state = check_spec_state(spec);
            let applied = state == TweakState::Applied;
            RegistryTweak {
                id: spec.id,
                title: spec.title,
                description: spec.description,
                category: spec.category,
                requires_reboot: spec.requires_reboot,
                applied,
                state,
                selected: applied,
            }
        })
        .collect()
}

pub fn refresh_tweak_states(tweaks: &mut [RegistryTweak]) {
    for tweak in tweaks.iter_mut() {
        if let Some(spec) = TWEAK_CATALOG.iter().find(|s| s.id == tweak.id) {
            let state = check_spec_state(spec);
            tweak.state = state;
            tweak.applied = state == TweakState::Applied;
        }
    }
}

pub fn apply_selected_tweaks(
    tweaks: &mut [RegistryTweak],
    backup: &mut BackupStore,
    audit: &mut AuditSession,
) -> (usize, usize) {
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for tweak in tweaks.iter_mut() {
        let Some(spec) = TWEAK_CATALOG.iter().find(|s| s.id == tweak.id) else {
            continue;
        };

        let cur_state = check_spec_state(spec);
        tweak.state = cur_state;
        tweak.applied = cur_state == TweakState::Applied;

        if tweak.selected && cur_state != TweakState::Applied {
            match apply_spec_with_backup(spec, backup) {
                Ok(()) => {
                    let next_state = check_spec_state(spec);
                    tweak.state = next_state;
                    tweak.applied = next_state == TweakState::Applied;
                    ok_count += 1;
                    audit.push("OK", "REGISTRY", tweak.title, "Applied tweak with raw backup");
                }
                Err(err) => {
                    tweak.state = check_spec_state(spec);
                    tweak.applied = tweak.state == TweakState::Applied;
                    err_count += 1;
                    audit.push("ERR", "REGISTRY", tweak.title, &err);
                }
            }
        } else if !tweak.selected
            && matches!(cur_state, TweakState::Applied | TweakState::PartiallyApplied)
        {
            if !has_backup_for_spec(spec, backup) {
                audit.push(
                    "SKIP",
                    "REVERT_REG",
                    tweak.title,
                    "No backup recorded by sudo tweak; external setting preserved",
                );
                continue;
            }
            match revert_spec(spec, backup) {
                Ok(()) => {
                    let next_state = check_spec_state(spec);
                    tweak.state = next_state;
                    tweak.applied = next_state == TweakState::Applied;
                    ok_count += 1;
                    audit.push("OK", "REVERT_REG", tweak.title, "Reverted from backup");
                }
                Err(err) => {
                    tweak.state = check_spec_state(spec);
                    tweak.applied = tweak.state == TweakState::Applied;
                    err_count += 1;
                    audit.push("ERR", "REVERT_REG", tweak.title, &err);
                }
            }
        }
    }

    (ok_count, err_count)
}

pub fn revert_selected_tweaks(
    tweaks: &mut [RegistryTweak],
    backup: &mut BackupStore,
    audit: &mut AuditSession,
) -> (usize, usize) {
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for tweak in tweaks.iter_mut() {
        if !tweak.selected {
            continue;
        }
        let Some(spec) = TWEAK_CATALOG.iter().find(|s| s.id == tweak.id) else {
            continue;
        };

        let cur_state = check_spec_state(spec);
        let has_bk = has_backup_for_spec(spec, backup);

        if !has_bk {
            if cur_state == TweakState::Default {
                tweak.state = TweakState::Default;
                tweak.applied = false;
                tweak.selected = false;
                audit.push(
                    "SKIP",
                    "REVERT_REG",
                    tweak.title,
                    "Not applied by sudo tweak (already default)",
                );
            } else {
                err_count += 1;
                audit.push(
                    "ERR",
                    "REVERT_REG",
                    tweak.title,
                    "No backup entry found; refusing to overwrite with guessed defaults",
                );
            }
            continue;
        }

        match revert_spec(spec, backup) {
            Ok(()) => {
                let next_state = check_spec_state(spec);
                tweak.state = next_state;
                tweak.applied = next_state == TweakState::Applied;
                tweak.selected = false;
                ok_count += 1;
                audit.push("OK", "REVERT_REG", tweak.title, "Reverted to backed-up state");
            }
            Err(err) => {
                tweak.state = check_spec_state(spec);
                tweak.applied = tweak.state == TweakState::Applied;
                err_count += 1;
                audit.push("ERR", "REVERT_REG", tweak.title, &err);
            }
        }
    }

    (ok_count, err_count)
}

pub fn restore_all_registry(
    tweaks: &mut [RegistryTweak],
    backup: &mut BackupStore,
    audit: &mut AuditSession,
) -> (usize, usize) {
    let keys: Vec<String> = backup.registry.keys().cloned().collect();
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for bk_key in keys {
        let Some(entry) = backup.registry.get(&bk_key).cloned() else {
            continue;
        };
        match restore_reg_backup(&entry) {
            Ok(()) => {
                backup.registry.remove(&bk_key);
                ok_count += 1;
                audit.push("OK", "RESTORE_REG", &entry.name, "Restored from backup");
            }
            Err(err) => {
                err_count += 1;
                audit.push("ERR", "RESTORE_REG", &entry.name, &err);
            }
        }
    }

    refresh_tweak_states(tweaks);
    for tweak in tweaks.iter_mut() {
        tweak.selected = tweak.applied;
    }
    (ok_count, err_count)
}

pub fn snapshot_tracked_entries() -> Vec<TrackedRegSnapshot> {
    let mut out = Vec::new();
    for spec in TWEAK_CATALOG {
        let entries = resolve_spec_entries(spec);
        for entry in entries {
            if let Ok(snap) = read_entry_for_snapshot(spec.title, &entry) {
                out.push(snap);
            }
        }
    }
    out
}

pub fn restore_tracked_snapshot(item: &TrackedRegSnapshot) -> Result<(), String> {
    let hive = Hive::from_str_strict(&item.hive)?.open_predef();
    if item.existed {
        let (key, _) = hive.create_subkey(&item.path).map_err(|e| e.to_string())?;
        if let Some(tag) = item.val_type.strip_prefix("RAW:") {
            let vtype = str_to_reg_type(tag)?;
            let bytes = decode_hex(&item.value)?;
            let raw = RegValue {
                vtype,
                bytes: Cow::Owned(bytes),
            };
            key.set_raw_value(&item.name, &raw)
                .map_err(|e| e.to_string())?;
        } else if item.val_type == "DWORD" {
            let v: u32 = item
                .value
                .parse()
                .map_err(|_| format!("Corrupt DWORD snapshot value '{}'", item.value))?;
            key.set_value(&item.name, &v).map_err(|e| e.to_string())?;
        } else if item.val_type == "SZ" {
            key.set_value(&item.name, &item.value)
                .map_err(|e| e.to_string())?;
        } else {
            return Err(format!("Unsupported snapshot value type '{}'", item.val_type));
        }
    } else {
        match hive.open_subkey_with_flags(&item.path, KEY_WRITE) {
            Ok(key) => {
                if let Err(err) = key.delete_value(&item.name)
                    && err.kind() != ErrorKind::NotFound
                {
                    return Err(err.to_string());
                }
            }
            Err(err) if err.kind() != ErrorKind::NotFound => return Err(err.to_string()),
            Err(_) => {}
        }
    }
    Ok(())
}

fn enumerate_active_nagle_interfaces() -> Vec<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(root) = hklm.open_subkey_with_flags(TCPIP_INTERFACES_PATH, KEY_READ) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for guid in root.enum_keys().filter_map(Result::ok) {
        let Ok(sub) = root.open_subkey_with_flags(&guid, KEY_READ) else {
            continue;
        };
        let dhcp_ip: String = sub.get_value("DhcpIPAddress").unwrap_or_default();
        let has_static = sub.get_raw_value("IPAddress").is_ok();
        let has_nagle_vals =
            sub.get_raw_value("TcpAckFrequency").is_ok() || sub.get_raw_value("TCPNoDelay").is_ok();
        if (!dhcp_ip.is_empty() && dhcp_ip != "0.0.0.0") || has_static || has_nagle_vals {
            out.push(format!("{}\\{}", TCPIP_INTERFACES_PATH, guid));
        }
    }
    out
}

fn resolve_spec_entries(spec: &TweakSpec) -> Vec<DynamicRegEntry> {
    if spec.dynamic_nagle {
        let mut out = Vec::new();
        for path in enumerate_active_nagle_interfaces() {
            out.push(DynamicRegEntry {
                hive: Hive::Hklm,
                path: path.clone(),
                name: "TcpAckFrequency".to_string(),
                apply: RegVal::Dword(1),
            });
            out.push(DynamicRegEntry {
                hive: Hive::Hklm,
                path,
                name: "TCPNoDelay".to_string(),
                apply: RegVal::Dword(1),
            });
        }
        return out;
    }

    spec.entries
        .iter()
        .map(|e| DynamicRegEntry {
            hive: e.hive,
            path: e.path.to_string(),
            name: e.name.to_string(),
            apply: e.apply,
        })
        .collect()
}

fn backup_key_for(hive: Hive, path: &str, name: &str) -> String {
    format!("{}\\{}::{}", hive.as_str(), path, name)
}

fn collect_backup_keys_for_spec(spec: &TweakSpec, backup: &BackupStore) -> Vec<String> {
    if spec.dynamic_nagle {
        let prefix = format!("HKLM\\{}\\", TCPIP_INTERFACES_PATH);
        let mut keys: BTreeSet<String> = backup
            .registry
            .keys()
            .filter(|k| {
                k.starts_with(&prefix)
                    && (k.ends_with("::TcpAckFrequency") || k.ends_with("::TCPNoDelay"))
            })
            .cloned()
            .collect();
        for entry in resolve_spec_entries(spec) {
            let k = backup_key_for(entry.hive, &entry.path, &entry.name);
            if backup.registry.contains_key(&k) {
                keys.insert(k);
            }
        }
        return keys.into_iter().collect();
    }

    spec.entries
        .iter()
        .map(|e| backup_key_for(e.hive, e.path, e.name))
        .filter(|k| backup.registry.contains_key(k))
        .collect()
}

fn has_backup_for_spec(spec: &TweakSpec, backup: &BackupStore) -> bool {
    !collect_backup_keys_for_spec(spec, backup).is_empty()
}

fn read_raw_entry(
    hive: Hive,
    path: &str,
    name: &str,
) -> Result<Option<RegValue<'static>>, String> {
    let root = hive.open_predef();
    let key = match root.open_subkey_with_flags(path, KEY_READ) {
        Ok(k) => k,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "Cannot read {}\\{}: {}",
                hive.as_str(),
                path,
                err
            ))
        }
    };

    match key.get_raw_value(name) {
        Ok(val) => Ok(Some(RegValue {
            vtype: val.vtype,
            bytes: Cow::Owned(val.bytes.into_owned()),
        })),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "Cannot read {}\\{}::{}: {}",
            hive.as_str(),
            path,
            name,
            err
        )),
    }
}

fn read_entry_for_backup(entry: &DynamicRegEntry) -> Result<RegBackup, String> {
    let raw_opt = read_raw_entry(entry.hive, &entry.path, &entry.name)?;
    match raw_opt {
        None => Ok(RegBackup {
            hive: entry.hive.as_str().to_string(),
            path: entry.path.clone(),
            name: entry.name.clone(),
            existed: false,
            val_type: "NONE".to_string(),
            dword_val: None,
            sz_val: None,
            applied_val_type: None,
            applied_bytes_hex: None,
        }),
        Some(raw) => {
            let type_name = reg_type_to_str(&raw.vtype)?;
            let dword_val = if raw.vtype == REG_DWORD && raw.bytes.len() == 4 {
                Some(u32::from_le_bytes([
                    raw.bytes[0],
                    raw.bytes[1],
                    raw.bytes[2],
                    raw.bytes[3],
                ]))
            } else {
                None
            };
            Ok(RegBackup {
                hive: entry.hive.as_str().to_string(),
                path: entry.path.clone(),
                name: entry.name.clone(),
                existed: true,
                val_type: format!("RAW:{}", type_name),
                dword_val,
                sz_val: Some(encode_hex(&raw.bytes)),
                applied_val_type: None,
                applied_bytes_hex: None,
            })
        }
    }
}

fn read_entry_for_snapshot(
    tweak_title: &str,
    entry: &DynamicRegEntry,
) -> Result<TrackedRegSnapshot, String> {
    let raw_opt = read_raw_entry(entry.hive, &entry.path, &entry.name)?;
    match raw_opt {
        None => Ok(TrackedRegSnapshot {
            tweak_title: tweak_title.to_string(),
            hive: entry.hive.as_str().to_string(),
            path: entry.path.clone(),
            name: entry.name.clone(),
            existed: false,
            val_type: "NONE".to_string(),
            value: String::new(),
        }),
        Some(raw) => {
            if raw.vtype == REG_DWORD && raw.bytes.len() == 4 {
                let v = u32::from_le_bytes([
                    raw.bytes[0],
                    raw.bytes[1],
                    raw.bytes[2],
                    raw.bytes[3],
                ]);
                Ok(TrackedRegSnapshot {
                    tweak_title: tweak_title.to_string(),
                    hive: entry.hive.as_str().to_string(),
                    path: entry.path.clone(),
                    name: entry.name.clone(),
                    existed: true,
                    val_type: "DWORD".to_string(),
                    value: v.to_string(),
                })
            } else if raw.vtype == REG_SZ {
                if let Some(decoded) = decode_utf16_sz(&raw.bytes) {
                    return Ok(TrackedRegSnapshot {
                        tweak_title: tweak_title.to_string(),
                        hive: entry.hive.as_str().to_string(),
                        path: entry.path.clone(),
                        name: entry.name.clone(),
                        existed: true,
                        val_type: "SZ".to_string(),
                        value: decoded,
                    });
                }
                Ok(TrackedRegSnapshot {
                    tweak_title: tweak_title.to_string(),
                    hive: entry.hive.as_str().to_string(),
                    path: entry.path.clone(),
                    name: entry.name.clone(),
                    existed: true,
                    val_type: format!("RAW:{}", reg_type_to_str(&raw.vtype)?),
                    value: encode_hex(&raw.bytes),
                })
            } else {
                Ok(TrackedRegSnapshot {
                    tweak_title: tweak_title.to_string(),
                    hive: entry.hive.as_str().to_string(),
                    path: entry.path.clone(),
                    name: entry.name.clone(),
                    existed: true,
                    val_type: format!("RAW:{}", reg_type_to_str(&raw.vtype)?),
                    value: encode_hex(&raw.bytes),
                })
            }
        }
    }
}

fn check_spec_state(spec: &TweakSpec) -> TweakState {
    let entries = resolve_spec_entries(spec);
    if entries.is_empty() {
        return TweakState::Default;
    }

    let mut matched = 0usize;
    let total = entries.len();

    for entry in &entries {
        let Ok(raw_opt) = read_raw_entry(entry.hive, &entry.path, &entry.name) else {
            return TweakState::Unknown;
        };
        let Some(raw) = raw_opt else {
            continue;
        };
        let is_match = match entry.apply {
            RegVal::Dword(expected) => {
                raw.vtype == REG_DWORD
                    && raw.bytes.len() == 4
                    && u32::from_le_bytes([
                        raw.bytes[0],
                        raw.bytes[1],
                        raw.bytes[2],
                        raw.bytes[3],
                    ]) == expected
            }
            RegVal::Sz(expected) => {
                raw.vtype == REG_SZ
                    && decode_utf16_sz(&raw.bytes)
                        .map(|s| s == expected)
                        .unwrap_or(false)
            }
        };
        if is_match {
            matched += 1;
        }
    }

    if matched == total {
        TweakState::Applied
    } else if matched == 0 {
        TweakState::Default
    } else {
        TweakState::PartiallyApplied
    }
}

fn apply_spec_with_backup(spec: &TweakSpec, backup: &mut BackupStore) -> Result<(), String> {
    let entries = resolve_spec_entries(spec);
    if entries.is_empty() {
        return Err("No active TCP/IP network interfaces found to configure.".to_string());
    }

    let mut pre_reads: Vec<(String, DynamicRegEntry, RegBackup, bool)> =
        Vec::with_capacity(entries.len());
    for entry in entries {
        let bk_key = backup_key_for(entry.hive, &entry.path, &entry.name);
        let original = read_entry_for_backup(&entry)?;
        let already_in_backup = backup.registry.contains_key(&bk_key);
        pre_reads.push((bk_key, entry, original, already_in_backup));
    }

    let mut applied_indices: Vec<usize> = Vec::new();
    for (idx, (bk_key, entry, original, _)) in pre_reads.iter().enumerate() {
        backup.record_registry_if_absent(bk_key.clone(), original.clone());
        // Write-ahead persistence BEFORE mutating the registry.
        crate::workspace::persist_backup_or_err(backup)
            .map_err(|e| format!("Write-ahead backup failed before '{}': {}", entry.name, e))?;

        let write_res = (|| -> Result<(), String> {
            let root = entry.hive.open_predef();
            let (key, _) = root.create_subkey(&entry.path).map_err(|e| e.to_string())?;
            set_reg_val(&key, &entry.name, entry.apply)
        })();

        match write_res {
            Ok(()) => {
                if let Ok(Some(applied_raw)) = read_raw_entry(entry.hive, &entry.path, &entry.name)
                    && let Ok(type_name) = reg_type_to_str(&applied_raw.vtype)
                {
                    backup.record_registry_applied(
                        bk_key,
                        type_name.to_string(),
                        encode_hex(&applied_raw.bytes),
                    );
                    if let Err(err) = crate::workspace::persist_backup_or_err(backup) {
                        return Err(format!(
                            "Applied '{}' but failed to persist applied-state backup: {}",
                            entry.name, err
                        ));
                    }
                }
                applied_indices.push(idx);
            }
            Err(err) => {
                let mut rollback_errs = Vec::new();
                for &rb_idx in applied_indices.iter().rev() {
                    let (rb_key, _, rb_orig, was_present) = &pre_reads[rb_idx];
                    if let Err(rb_err) = restore_reg_backup(rb_orig) {
                        rollback_errs.push(format!("{}: {}", rb_orig.name, rb_err));
                    } else if !*was_present {
                        backup.registry.remove(rb_key);
                    }
                }
                if !pre_reads[idx].3 {
                    backup.registry.remove(bk_key);
                }
                let _ = crate::workspace::persist_backup_or_err(backup);
                return if rollback_errs.is_empty() {
                    Err(format!("Failed on {}: {} (rolled back)", entry.name, err))
                } else {
                    Err(format!(
                        "Failed on {}: {} (rollback errors: {})",
                        entry.name,
                        err,
                        rollback_errs.join("; ")
                    ))
                };
            }
        }
    }

    let _ = crate::workspace::persist_backup_or_err(backup);
    Ok(())
}

fn revert_spec(spec: &TweakSpec, backup: &mut BackupStore) -> Result<(), String> {
    let bk_keys = collect_backup_keys_for_spec(spec, backup);
    if bk_keys.is_empty() {
        return Err("No backup entry found; refusing to overwrite with guessed defaults.".to_string());
    }

    let mut errors = Vec::new();
    for bk_key in bk_keys {
        let Some(saved) = backup.registry.get(&bk_key).cloned() else {
            continue;
        };
        match restore_reg_backup(&saved) {
            Ok(()) => {
                backup.registry.remove(&bk_key);
                let _ = crate::workspace::persist_backup_or_err(backup);
            }
            Err(err) => {
                errors.push(format!("{}: {}", saved.name, err));
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Partial revert error (remaining backups preserved): {}",
            errors.join("; ")
        ))
    }
}

fn restore_reg_backup(saved: &RegBackup) -> Result<(), String> {
    let hive = Hive::from_str_strict(&saved.hive)?;
    // If we recorded the exact value we applied, verify it was not changed externally.
    if let (Some(exp_type), Some(exp_hex)) =
        (saved.applied_val_type.as_deref(), saved.applied_bytes_hex.as_deref())
    {
        match read_raw_entry(hive, &saved.path, &saved.name) {
            Ok(Some(cur)) => {
                let cur_type = reg_type_to_str(&cur.vtype).unwrap_or("UNSUPPORTED");
                let cur_hex = encode_hex(&cur.bytes);
                if cur_type != exp_type || !cur_hex.eq_ignore_ascii_case(exp_hex) {
                    return Err(format!(
                        "CONFLICT: '{}' was modified externally after apply; backup preserved.",
                        saved.name
                    ));
                }
            }
            Ok(None) => {
                return Err(format!(
                    "CONFLICT: '{}' was removed externally after apply; backup preserved.",
                    saved.name
                ));
            }
            Err(err) => {
                return Err(format!(
                    "Could not verify current value of '{}' before revert: {}",
                    saved.name, err
                ));
            }
        }
    }
    let root = hive.open_predef();
    if saved.existed {
        let (key, _) = root.create_subkey(&saved.path).map_err(|e| e.to_string())?;
        if let Some(tag) = saved.val_type.strip_prefix("RAW:") {
            let vtype = str_to_reg_type(tag)?;
            let hex = saved
                .sz_val
                .as_deref()
                .ok_or_else(|| format!("Corrupt backup for '{}': missing raw bytes", saved.name))?;
            let bytes = decode_hex(hex)?;
            let raw = RegValue {
                vtype,
                bytes: Cow::Owned(bytes),
            };
            key.set_raw_value(&saved.name, &raw)
                .map_err(|e| e.to_string())?;
        } else if saved.val_type == "DWORD" {
            let v = saved.dword_val.ok_or_else(|| {
                format!("Corrupt legacy DWORD backup for '{}': missing value", saved.name)
            })?;
            key.set_value(&saved.name, &v).map_err(|e| e.to_string())?;
        } else if saved.val_type == "SZ" {
            let v = saved.sz_val.as_deref().ok_or_else(|| {
                format!("Corrupt legacy SZ backup for '{}': missing value", saved.name)
            })?;
            key.set_value(&saved.name, &v).map_err(|e| e.to_string())?;
        } else {
            return Err(format!(
                "Unsupported backup value type '{}' for '{}'",
                saved.val_type, saved.name
            ));
        }
    } else {
        match root.open_subkey_with_flags(&saved.path, KEY_WRITE) {
            Ok(key) => {
                if let Err(err) = key.delete_value(&saved.name)
                    && err.kind() != ErrorKind::NotFound
                {
                    return Err(err.to_string());
                }
            }
            Err(err) if err.kind() != ErrorKind::NotFound => return Err(err.to_string()),
            Err(_) => {}
        }
    }
    Ok(())
}

fn set_reg_val(key: &RegKey, name: &str, val: RegVal) -> Result<(), String> {
    match val {
        RegVal::Dword(v) => key.set_value(name, &v).map_err(|e| e.to_string()),
        RegVal::Sz(v) => key.set_value(name, &v).map_err(|e| e.to_string()),
    }
}

fn reg_type_to_str(t: &winreg::enums::RegType) -> Result<&'static str, String> {
    match t {
        REG_NONE => Ok("REG_NONE"),
        REG_SZ => Ok("REG_SZ"),
        REG_EXPAND_SZ => Ok("REG_EXPAND_SZ"),
        REG_BINARY => Ok("REG_BINARY"),
        REG_DWORD => Ok("REG_DWORD"),
        REG_DWORD_BIG_ENDIAN => Ok("REG_DWORD_BIG_ENDIAN"),
        REG_LINK => Ok("REG_LINK"),
        REG_MULTI_SZ => Ok("REG_MULTI_SZ"),
        REG_RESOURCE_LIST => Ok("REG_RESOURCE_LIST"),
        REG_FULL_RESOURCE_DESCRIPTOR => Ok("REG_FULL_RESOURCE_DESCRIPTOR"),
        REG_RESOURCE_REQUIREMENTS_LIST => Ok("REG_RESOURCE_REQUIREMENTS_LIST"),
        REG_QWORD => Ok("REG_QWORD"),
    }
}

fn str_to_reg_type(s: &str) -> Result<winreg::enums::RegType, String> {
    match s {
        "REG_NONE" => Ok(REG_NONE),
        "REG_SZ" => Ok(REG_SZ),
        "REG_EXPAND_SZ" => Ok(REG_EXPAND_SZ),
        "REG_BINARY" => Ok(REG_BINARY),
        "REG_DWORD" => Ok(REG_DWORD),
        "REG_DWORD_BIG_ENDIAN" => Ok(REG_DWORD_BIG_ENDIAN),
        "REG_LINK" => Ok(REG_LINK),
        "REG_MULTI_SZ" => Ok(REG_MULTI_SZ),
        "REG_RESOURCE_LIST" => Ok(REG_RESOURCE_LIST),
        "REG_FULL_RESOURCE_DESCRIPTOR" => Ok(REG_FULL_RESOURCE_DESCRIPTOR),
        "REG_RESOURCE_REQUIREMENTS_LIST" => Ok(REG_RESOURCE_REQUIREMENTS_LIST),
        "REG_QWORD" => Ok(REG_QWORD),
        other => Err(format!("Unsupported registry type '{}'", other)),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("Corrupt hex backup payload (odd length)".to_string());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        let pair = std::str::from_utf8(&raw[i..i + 2])
            .map_err(|_| "Invalid UTF-8 in hex payload".to_string())?;
        let byte = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("Invalid hex byte '{}'", pair))?;
        out.push(byte);
        i += 2;
    }
    Ok(out)
}

fn decode_utf16_sz(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut units: Vec<u16> = bytes
        .as_chunks::<2>().0.iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16(&units).ok()
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip_and_validation() {
        let data = [0x00u8, 0x0a, 0xff, 0x12, 0xcd];
        let h = encode_hex(&data);
        assert_eq!(h, "000aff12cd");
        assert_eq!(decode_hex(&h).unwrap(), data);
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
    }

    #[test]
    fn strict_hive_and_type_parsing() {
        assert_eq!(Hive::from_str_strict("HKCU").unwrap(), Hive::Hkcu);
        assert_eq!(Hive::from_str_strict("HKLM").unwrap(), Hive::Hklm);
        assert!(Hive::from_str_strict("HKCR").is_err());
        assert_eq!(
            reg_type_to_str(&str_to_reg_type("REG_FULL_RESOURCE_DESCRIPTOR").unwrap()).unwrap(),
            "REG_FULL_RESOURCE_DESCRIPTOR"
        );
        assert_eq!(
            reg_type_to_str(&str_to_reg_type("REG_RESOURCE_REQUIREMENTS_LIST").unwrap()).unwrap(),
            "REG_RESOURCE_REQUIREMENTS_LIST"
        );
        assert!(str_to_reg_type("REG_MYSTERY").is_err());
    }
}