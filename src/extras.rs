use std::borrow::Cow;
use std::ffi::c_void;
use std::fs;
use std::io::ErrorKind;
use std::mem::transmute;
use std::path::{Path, PathBuf};
use std::process::Command;
use sysinfo::{ProcessesToUpdate, System};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::{RegKey, RegValue};

use crate::workspace::AuditSession;

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
use windows_sys::Win32::Foundation::FreeLibrary;
#[cfg(windows)]
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[derive(Clone, Copy, Debug)]
pub struct DebloatSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub packages: &'static [&'static str],
}

#[derive(Clone, Debug)]
pub struct DebloatItem {
    pub spec: DebloatSpec,
    pub selected: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickCleanId {
    FreeRamNow,
    CreateRestorePoint,
    FlushDns,
    CleanTemp,
    ClearShaderCache,
    ClearWuDownloadCache,
    RestartExplorer,
    UltimatePowerPlan,
    DisableHibernation,
}

#[derive(Clone, Copy, Debug)]
pub struct QuickCleanSpec {
    pub id: QuickCleanId,
    pub title: &'static str,
    pub description: &'static str,
    pub button_label: &'static str,
    pub destructive: bool,
    pub async_heavy: bool,
}

#[derive(Clone, Debug)]
pub struct QuickCleanAuditEntry {
    pub status: &'static str,
    pub category: &'static str,
    pub target: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct QuickCleanDetachedResult {
    pub id: QuickCleanId,
    pub status: &'static str,
    pub outcome: Result<String, String>,
    pub audit_entries: Vec<QuickCleanAuditEntry>,
}

#[derive(Default)]
struct SafeCleanStats {
    files_deleted: usize,
    dirs_deleted: usize,
    freed_bytes: u64,
    skipped_count: usize,
    failed_count: usize,
}

pub const DEBLOAT_CATALOG: &[DebloatSpec] = &[
    DebloatSpec {
        id: "edge",
        name: "Microsoft Edge Browser",
        description: "Uninstalls Edge system binaries while keeping WebView2 and blocks auto-reinstall.",
        packages: &[],
    },
    DebloatSpec {
        id: "onedrive",
        name: "Microsoft OneDrive",
        description: "Runs the built-in OneDrive uninstaller cleanly.",
        packages: &[],
    },
    DebloatSpec {
        id: "teams",
        name: "Microsoft Teams",
        description: "Removes MSTeams and MicrosoftTeams UWP packages for all users.",
        packages: &["MSTeams", "MicrosoftTeams"],
    },
    DebloatSpec {
        id: "todos",
        name: "Microsoft To Do",
        description: "Removes Microsoft.Todos task planner app.",
        packages: &["Microsoft.Todos"],
    },
    DebloatSpec {
        id: "copilot",
        name: "Microsoft Copilot App",
        description: "Removes the standalone Microsoft.Copilot UWP application.",
        packages: &["Microsoft.Copilot"],
    },
    DebloatSpec {
        id: "clipchamp",
        name: "Clipchamp Video Editor",
        description: "Removes Clipchamp.Clipchamp bundled video editor.",
        packages: &["Clipchamp.Clipchamp"],
    },
    DebloatSpec {
        id: "outlook_mail",
        name: "New Outlook, Mail & Calendar",
        description: "Removes OutlookForWindows and legacy Mail & Calendar packages.",
        packages: &["Microsoft.OutlookForWindows", "microsoft.windowscommunicationsapps"],
    },
    DebloatSpec {
        id: "xbox_suite",
        name: "Xbox App & Identity Suite",
        description: "Removes GamingApp, XboxApp, XboxIdentityProvider, and Xbox.TCUI.",
        packages: &[
            "Microsoft.GamingApp",
            "Microsoft.XboxApp",
            "Microsoft.XboxIdentityProvider",
            "Microsoft.Xbox.TCUI",
        ],
    },
    DebloatSpec {
        id: "game_bar",
        name: "Xbox Game Bar Overlay",
        description: "Removes XboxGamingOverlay, XboxGameOverlay, and SpeechToTextOverlay.",
        packages: &[
            "Microsoft.XboxGamingOverlay",
            "Microsoft.XboxGameOverlay",
            "Microsoft.XboxSpeechToTextOverlay",
        ],
    },
    DebloatSpec {
        id: "phone_link",
        name: "Phone Link (Your Phone)",
        description: "Removes Microsoft.YourPhone across all user profiles.",
        packages: &["Microsoft.YourPhone"],
    },
    DebloatSpec {
        id: "bing_suite",
        name: "Bing News, Weather & Finance",
        description: "Removes BingNews, BingWeather, BingFinance, and BingSports.",
        packages: &[
            "Microsoft.BingNews",
            "Microsoft.BingWeather",
            "Microsoft.BingFinance",
            "Microsoft.BingSports",
        ],
    },
    DebloatSpec {
        id: "dev_home",
        name: "Dev Home",
        description: "Removes Microsoft.Windows.DevHome.",
        packages: &["Microsoft.Windows.DevHome"],
    },
    DebloatSpec {
        id: "power_automate",
        name: "Power Automate Desktop",
        description: "Removes Microsoft.PowerAutomateDesktop.",
        packages: &["Microsoft.PowerAutomateDesktop"],
    },
    DebloatSpec {
        id: "solitaire",
        name: "Microsoft Solitaire Collection",
        description: "Removes Microsoft.MicrosoftSolitaireCollection.",
        packages: &["Microsoft.MicrosoftSolitaireCollection"],
    },
    DebloatSpec {
        id: "feedback_help",
        name: "Feedback Hub, Get Help & Tips",
        description: "Removes WindowsFeedbackHub, GetHelp, and Getstarted.",
        packages: &[
            "Microsoft.WindowsFeedbackHub",
            "Microsoft.GetHelp",
            "Microsoft.Getstarted",
        ],
    },
    DebloatSpec {
        id: "assist_notes",
        name: "Quick Assist, Sticky Notes & Cortana",
        description: "Removes QuickAssist, MicrosoftStickyNotes, and legacy Cortana.",
        packages: &[
            "MicrosoftCorporationII.QuickAssist",
            "Microsoft.MicrosoftStickyNotes",
            "Microsoft.549981C3F5F10",
        ],
    },
];

pub const QUICK_CLEAN_ACTIONS: &[QuickCleanSpec] = &[
    QuickCleanSpec {
        id: QuickCleanId::FreeRamNow,
        title: "Free RAM Now (Standby & Working Sets)",
        description: "Manual only: trims working sets/standby list via undocumented NtSetSystemInformation. Does not guarantee FPS or RAM gains.",
        button_label: "Free RAM",
        destructive: false,
        async_heavy: false,
    },
    QuickCleanSpec {
        id: QuickCleanId::CreateRestorePoint,
        title: "Create System Restore Point",
        description: "Creates a Windows restore point before applying services or registry changes.",
        button_label: "Create Backup",
        destructive: false,
        async_heavy: true,
    },
    QuickCleanSpec {
        id: QuickCleanId::ClearShaderCache,
        title: "Clear DirectX & GPU Shader Cache",
        description: "Deletes stale D3DSCache, NVIDIA DXCache/GLCache, and AMD DxCache files safely.",
        button_label: "Clear Shaders",
        destructive: false,
        async_heavy: true,
    },
    QuickCleanSpec {
        id: QuickCleanId::CleanTemp,
        title: "Clean Temporary Files",
        description: "Safely removes unlocked files in user TEMP and Windows Temp directories without following links.",
        button_label: "Clean Temp",
        destructive: false,
        async_heavy: true,
    },
    QuickCleanSpec {
        id: QuickCleanId::ClearWuDownloadCache,
        title: "Clear Windows Update Download Cache",
        description: "Clears %SystemRoot%\\SoftwareDistribution\\Download contents only while preserving DataStore and original wuauserv/BITS states. Windows may re-download incomplete updates.",
        button_label: "Clear WU Cache",
        destructive: false,
        async_heavy: true,
    },
    QuickCleanSpec {
        id: QuickCleanId::FlushDns,
        title: "Flush DNS Resolver Cache",
        description: "Clears stale DNS records via ipconfig /flushdns.",
        button_label: "Flush DNS",
        destructive: false,
        async_heavy: false,
    },
    QuickCleanSpec {
        id: QuickCleanId::RestartExplorer,
        title: "Restart Windows Explorer Shell",
        description: "Refreshes taskbar and desktop shell to clear UI memory leaks.",
        button_label: "Restart Explorer",
        destructive: false,
        async_heavy: false,
    },
    QuickCleanSpec {
        id: QuickCleanId::UltimatePowerPlan,
        title: "Enable Ultimate Performance Plan",
        description: "Activates the Windows Ultimate Performance power scheme (reusing existing if present).",
        button_label: "Activate Plan",
        destructive: false,
        async_heavy: false,
    },
    QuickCleanSpec {
        id: QuickCleanId::DisableHibernation,
        title: "Disable Hibernation (hiberfil.sys)",
        description: "Disables hibernation (also disables Windows Fast Startup) to reclaim drive space.",
        button_label: "Disable",
        destructive: true,
        async_heavy: false,
    },
];

pub fn load_debloat_items() -> Vec<DebloatItem> {
    DEBLOAT_CATALOG
        .iter()
        .map(|&spec| DebloatItem {
            spec,
            selected: false,
        })
        .collect()
}

pub fn remove_selected_debloat(items: &mut [DebloatItem], audit: &mut AuditSession) -> (usize, usize) {
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for item in items.iter_mut() {
        if !item.selected {
            continue;
        }
        let res = match item.spec.id {
            "edge" => remove_edge(),
            "onedrive" => remove_onedrive(),
            _ => remove_uwp_packages(item.spec.packages),
        };
        match res {
            Ok(detail) => {
                item.selected = false;
                ok_count += 1;
                audit.push("OK", "DEBLOAT", item.spec.name, &detail);
            }
            Err(err) => {
                err_count += 1;
                audit.push("ERR", "DEBLOAT", item.spec.name, &err);
            }
        }
    }

    (ok_count, err_count)
}

pub fn run_quick_clean_detached(id: QuickCleanId) -> QuickCleanDetachedResult {
    let label = QUICK_CLEAN_ACTIONS
        .iter()
        .find(|s| s.id == id)
        .map(|s| s.title)
        .unwrap_or("Quick Clean");

    if id == QuickCleanId::ClearWuDownloadCache {
        return clear_wu_download_cache(label);
    }

    let (status, outcome) = match id {
        QuickCleanId::FreeRamNow => match free_ram_now_native() {
            Ok((_, msg)) => ("OK", Ok(msg)),
            Err(e) => ("ERR", Err(e)),
        },
        QuickCleanId::CreateRestorePoint => match create_restore_point() {
            Ok(msg) => ("OK", Ok(msg)),
            Err(e) => ("ERR", Err(e)),
        },
        QuickCleanId::FlushDns => match flush_dns() {
            Ok(msg) => ("OK", Ok(msg)),
            Err(e) => ("ERR", Err(e)),
        },
        QuickCleanId::CleanTemp => clean_temp(),
        QuickCleanId::ClearShaderCache => clear_shader_cache(),
        QuickCleanId::ClearWuDownloadCache => unreachable!(),
        QuickCleanId::RestartExplorer => match restart_explorer() {
            Ok(msg) => ("OK", Ok(msg)),
            Err(e) => ("ERR", Err(e)),
        },
        QuickCleanId::UltimatePowerPlan => match enable_ultimate_performance() {
            Ok(msg) => ("OK", Ok(msg)),
            Err(e) => ("ERR", Err(e)),
        },
        QuickCleanId::DisableHibernation => match disable_hibernation() {
            Ok(msg) => ("OK", Ok(msg)),
            Err(e) => ("ERR", Err(e)),
        },
    };

    let detail = match &outcome {
        Ok(msg) => msg.clone(),
        Err(err) => err.clone(),
    };

    QuickCleanDetachedResult {
        id,
        status,
        outcome,
        audit_entries: vec![QuickCleanAuditEntry {
            status,
            category: "CLEAN",
            target: label.to_string(),
            detail,
        }],
    }
}

pub fn current_ram_gb() -> (f64, f64) {
    let Ok(mut sys) = System::new() else {
        return (0.0, 0.0);
    };
    sys.refresh_memory();
    let used = sys.used_memory() as f64 / (1024.0 * 1024.0 * 1024.0);
    let total = sys.total_memory() as f64 / (1024.0 * 1024.0 * 1024.0);
    (used, total)
}

pub fn detect_system_drive_type() -> String {
    let script = r#"
$letter = $env:SystemDrive.TrimEnd(':')
$part = Get-Partition -DriveLetter $letter -ErrorAction SilentlyContinue
if ($null -ne $part) {
    $disk = $part | Get-Disk -ErrorAction SilentlyContinue
    if ($null -ne $disk) {
        $pd = Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object {
            [string]$_.DeviceId -eq [string]$disk.Number -or ($_.UniqueId -and $disk.UniqueId -and $_.UniqueId -eq $disk.UniqueId)
        } | Select-Object -First 1
        if ($pd -and $pd.MediaType -and $pd.MediaType -ne 'Unspecified') {
            $pd.MediaType
        } elseif ($disk.BusType -eq 'Virtual' -or $disk.Model -match 'Virtual|VMware|QEMU|VBOX') {
            'Virtual'
        } else {
            'Unknown'
        }
    } else { 'Unknown' }
} else { 'Unknown' }
"#;
    let Ok(out) = run_hidden(
        "powershell.exe",
        &["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
    ) else {
        return "Unknown".to_string();
    };
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "Unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn free_ram_now(audit: &mut AuditSession) -> Result<String, String> {
    match free_ram_now_native() {
        Ok((_, msg)) => {
            audit.push("OK", "MEMORY", "Free RAM Now", &msg);
            Ok(msg)
        }
        Err(err) => {
            audit.push("ERR", "MEMORY", "Free RAM Now", &err);
            Err(err)
        }
    }
}

#[repr(C)]
struct TokPriv {
    count: u32,
    luid_low: u32,
    luid_high: i32,
    attr: u32,
}

#[cfg(windows)]
fn free_ram_now_native() -> Result<(f64, String), String> {
    let (before_gb, _) = current_ram_gb();

    unsafe {
        let k32 = LoadLibraryA(c"kernel32.dll".as_ptr().cast::<u8>());
        let adv = LoadLibraryA(c"advapi32.dll".as_ptr().cast::<u8>());
        let nt = LoadLibraryA(c"ntdll.dll".as_ptr().cast::<u8>());

        if k32.is_null() || adv.is_null() || nt.is_null() {
            if !k32.is_null() {
                FreeLibrary(k32);
            }
            if !adv.is_null() {
                FreeLibrary(adv);
            }
            if !nt.is_null() {
                FreeLibrary(nt);
            }
            return Err("Failed to load Windows memory libraries.".to_string());
        }

        let res = (|| -> Result<(), String> {
            let p_proc = GetProcAddress(k32, c"GetCurrentProcess".as_ptr().cast::<u8>())
                .ok_or_else(|| "GetCurrentProcess missing".to_string())?;
            let p_close = GetProcAddress(k32, c"CloseHandle".as_ptr().cast::<u8>())
                .ok_or_else(|| "CloseHandle missing".to_string())?;
            let p_last_error = GetProcAddress(k32, c"GetLastError".as_ptr().cast::<u8>())
                .ok_or_else(|| "GetLastError missing".to_string())?;
            let p_set_last_error = GetProcAddress(k32, c"SetLastError".as_ptr().cast::<u8>())
                .ok_or_else(|| "SetLastError missing".to_string())?;

            let p_open_tok = GetProcAddress(adv, c"OpenProcessToken".as_ptr().cast::<u8>())
                .ok_or_else(|| "OpenProcessToken missing".to_string())?;
            let p_lookup = GetProcAddress(adv, c"LookupPrivilegeValueW".as_ptr().cast::<u8>())
                .ok_or_else(|| "LookupPrivilegeValueW missing".to_string())?;
            let p_adjust = GetProcAddress(adv, c"AdjustTokenPrivileges".as_ptr().cast::<u8>())
                .ok_or_else(|| "AdjustTokenPrivileges missing".to_string())?;

            let p_nt_set = GetProcAddress(nt, c"NtSetSystemInformation".as_ptr().cast::<u8>())
                .ok_or_else(|| "NtSetSystemInformation missing".to_string())?;

            let get_proc: unsafe extern "system" fn() -> *mut c_void = transmute(p_proc);
            let close_handle: unsafe extern "system" fn(*mut c_void) -> i32 = transmute(p_close);
            let get_last_error: unsafe extern "system" fn() -> u32 = transmute(p_last_error);
            let set_last_error: unsafe extern "system" fn(u32) = transmute(p_set_last_error);

            let open_tok: unsafe extern "system" fn(
                *mut c_void,
                u32,
                *mut *mut c_void,
            ) -> i32 = transmute(p_open_tok);

            let lookup_priv: unsafe extern "system" fn(
                *const u16,
                *const u16,
                *mut u64,
            ) -> i32 = transmute(p_lookup);

            let adjust_priv: unsafe extern "system" fn(
                *mut c_void,
                i32,
                *const TokPriv,
                u32,
                *mut c_void,
                *mut u32,
            ) -> i32 = transmute(p_adjust);

            let nt_set: unsafe extern "system" fn(i32, *const c_void, u32) -> i32 =
                transmute(p_nt_set);

            let mut tok: *mut c_void = std::ptr::null_mut();

            if open_tok(get_proc(), 0x28, &mut tok) == 0 || tok.is_null() {
                return Err(format!(
                    "OpenProcessToken failed. Windows error: {}",
                    get_last_error()
                ));
            }

            let token_result = (|| -> Result<(), String> {
                let priv_w: Vec<u16> = "SeProfileSingleProcessPrivilege\0".encode_utf16().collect();
                let mut luid: u64 = 0;

                if lookup_priv(std::ptr::null(), priv_w.as_ptr(), &mut luid) == 0 {
                    return Err(format!(
                        "LookupPrivilegeValueW failed. Windows error: {}",
                        get_last_error()
                    ));
                }

                let tp = TokPriv {
                    count: 1,
                    luid_low: (luid & 0xFFFF_FFFF) as u32,
                    luid_high: ((luid >> 32) & 0xFFFF_FFFF) as i32,
                    attr: 2,
                };

                let mut previous = TokPriv {
                    count: 0,
                    luid_low: 0,
                    luid_high: 0,
                    attr: 0,
                };

                let mut returned_len = 0u32;

                set_last_error(0);
                let adjusted = adjust_priv(
                    tok,
                    0,
                    &tp,
                    std::mem::size_of::<TokPriv>() as u32,
                    &mut previous as *mut TokPriv as *mut c_void,
                    &mut returned_len,
                );
                let adjust_error = get_last_error();

                if adjusted == 0 || adjust_error != 0 {
                    let restore_ok = if previous.count == 0 {
                        true
                    } else {
                        set_last_error(0);
                        let restored = adjust_priv(
                            tok,
                            0,
                            &previous,
                            0,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                        );
                        let restore_error = get_last_error();
                        restored != 0 && restore_error == 0
                    };

                    let reason = if adjusted == 0 {
                        format!(
                            "AdjustTokenPrivileges failed. Windows error: {}",
                            adjust_error
                        )
                    } else if adjust_error == 1300 {
                        "Required privilege is not assigned to this process.".to_string()
                    } else {
                        format!(
                            "Privilege activation failed. Windows error: {}",
                            adjust_error
                        )
                    };

                    return Err(if restore_ok {
                        reason
                    } else {
                        format!(
                            "{} Previous privilege state could not be restored.",
                            reason
                        )
                    });
                }

                let mut failures = Vec::new();
                for command in [2i32, 3i32, 4i32] {
                    let status = nt_set(
                        80,
                        &command as *const i32 as *const c_void,
                        std::mem::size_of::<i32>() as u32,
                    );

                    if status < 0 {
                        failures.push(format!(
                            "Memory command {} failed with NTSTATUS 0x{:08X}",
                            command, status as u32
                        ));
                    }
                }

                let restore_ok = if previous.count == 0 {
                    true
                } else {
                    set_last_error(0);
                    let restored = adjust_priv(
                        tok,
                        0,
                        &previous,
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    );
                    let restore_error = get_last_error();
                    restored != 0 && restore_error == 0
                };

                if !restore_ok {
                    let msg = if failures.is_empty() {
                        "Previous privilege state could not be restored.".to_string()
                    } else {
                        format!(
                            "{}; Previous privilege state could not be restored.",
                            failures.join("; ")
                        )
                    };
                    return Err(msg);
                }

                if !failures.is_empty() {
                    return Err(failures.join("; "));
                }

                Ok(())
            })();

            close_handle(tok);
            token_result
        })();

        FreeLibrary(nt);
        FreeLibrary(adv);
        FreeLibrary(k32);

        res?;
    }

    std::thread::sleep(std::time::Duration::from_millis(250));

    let (after_gb, _) = current_ram_gb();
    let observed_drop_mb = (before_gb - after_gb) * 1024.0;

    Ok((
        observed_drop_mb,
        format!(
            "Memory purge commands completed. Observed used-RAM change: {:+.0} MB (positive means usage decreased).",
            observed_drop_mb
        ),
    ))
}

#[cfg(not(windows))]
fn free_ram_now_native() -> Result<(f64, String), String> {
    Err("Windows only".to_string())
}

pub fn current_power_plan_name() -> String {
    let Ok(out) = run_hidden("powercfg.exe", &["/getactivescheme"]) else {
        return "Unknown".to_string();
    };
    if let (Some(start), Some(end)) = (out.rfind('('), out.rfind(')'))
        && end > start + 1
    {
        return out[start + 1..end].trim().to_string();
    }
    "Default".to_string()
}

fn resolve_trusted_program(program: &str) -> PathBuf {
    let p = Path::new(program);
    if p.is_absolute() || program.contains('\\') || program.contains('/') {
        return p.to_path_buf();
    }
    let root = resolve_windows_dir()
        .unwrap_or_else(|_| PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string())));
    let candidate = match program.to_ascii_lowercase().as_str() {
        "powershell.exe" => root.join("System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        "ipconfig.exe" | "powercfg.exe" | "taskkill.exe" | "sc.exe" | "schtasks.exe" | "net.exe" | "reg.exe" => {
            root.join("System32").join(program)
        }
        _ => return p.to_path_buf(),
    };
    if candidate.is_file() {
        candidate
    } else {
        p.to_path_buf()
    }
}

pub fn run_hidden(program: &str, args: &[&str]) -> Result<String, String> {
    let resolved = resolve_trusted_program(program);
    let mut cmd = Command::new(resolved);
    cmd.args(args);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd.output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if output.status.success() {
        Ok(stdout)
    } else {
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(if detail.is_empty() {
            format!("exit code {:?}", output.status.code())
        } else {
            detail
        })
    }
}

#[cfg(windows)]
fn resolve_windows_dir() -> Result<PathBuf, String> {
    unsafe {
        let k32 = LoadLibraryA(c"kernel32.dll".as_ptr().cast::<u8>());
        if !k32.is_null() {
            if let Some(p_get_win) = GetProcAddress(k32, c"GetWindowsDirectoryW".as_ptr().cast::<u8>()) {
                let get_win: unsafe extern "system" fn(*mut u16, u32) -> u32 = transmute(p_get_win);
                let mut buf = vec![0u16; 260];
                let len = get_win(buf.as_mut_ptr(), buf.len() as u32);
                if len > buf.len() as u32 {
                    buf.resize(len as usize, 0);
                    let len2 = get_win(buf.as_mut_ptr(), buf.len() as u32);
                    if len2 > 0 && (len2 as usize) < buf.len() {
                        let path = PathBuf::from(String::from_utf16_lossy(&buf[..len2 as usize]));
                        FreeLibrary(k32);
                        return Ok(path);
                    }
                } else if len > 0 {
                    let path = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
                    FreeLibrary(k32);
                    return Ok(path);
                }
            }
            FreeLibrary(k32);
        }
    }

    if let Some(sr) = std::env::var_os("SystemRoot") {
        let p = PathBuf::from(sr);
        if !p.as_os_str().is_empty() {
            return Ok(p);
        }
    }

    Err("Could not determine the Windows SystemRoot directory.".to_string())
}

#[cfg(not(windows))]
fn resolve_windows_dir() -> Result<PathBuf, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct ScmServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct ScmServiceStatusProcess {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
    process_id: u32,
    service_flags: u32,
}

#[cfg(windows)]
#[repr(C)]
struct ScmQueryServiceConfigW {
    service_type: u32,
    start_type: u32,
    error_control: u32,
    binary_path_name: *mut u16,
    load_order_group: *mut u16,
    tag_id: u32,
    dependencies: *mut u16,
    service_start_name: *mut u16,
    display_name: *mut u16,
}

#[cfg(windows)]
#[derive(Clone, Debug)]
struct WuServiceSnapshot {
    name: &'static str,
    exists: bool,
    was_running: bool,
    before_state_code: u32,
    before_state_label: String,
    start_type_label: String,
}

#[cfg(windows)]
fn scm_state_label(code: u32) -> &'static str {
    match code {
        1 => "Stopped",
        2 => "StartPending",
        3 => "StopPending",
        4 => "Running",
        5 => "ContinuePending",
        6 => "PausePending",
        7 => "Paused",
        _ => "Unknown",
    }
}

#[cfg(windows)]
fn scm_start_type_label(start_type: u32, delayed: bool) -> &'static str {
    match start_type {
        0 => "Boot",
        1 => "System",
        2 => {
            if delayed {
                "Automatic (Delayed)"
            } else {
                "Automatic"
            }
        }
        3 => "Manual",
        4 => "Disabled",
        _ => "Unknown",
    }
}

#[cfg(windows)]
struct ScmApi {
    adv: *mut c_void,
    k32: *mut c_void,
    open_scm: unsafe extern "system" fn(*const u16, *const u16, u32) -> *mut c_void,
    open_svc: unsafe extern "system" fn(*mut c_void, *const u16, u32) -> *mut c_void,
    close_svc: unsafe extern "system" fn(*mut c_void) -> i32,
    query_status_ex: unsafe extern "system" fn(*mut c_void, i32, *mut u8, u32, *mut u32) -> i32,
    query_config: unsafe extern "system" fn(*mut c_void, *mut u8, u32, *mut u32) -> i32,
    query_config2: unsafe extern "system" fn(*mut c_void, u32, *mut u8, u32, *mut u32) -> i32,
    control_svc: unsafe extern "system" fn(*mut c_void, u32, *mut ScmServiceStatus) -> i32,
    start_svc: unsafe extern "system" fn(*mut c_void, u32, *const *const u16) -> i32,
    get_last_error: unsafe extern "system" fn() -> u32,
}

#[cfg(windows)]
impl Drop for ScmApi {
    fn drop(&mut self) {
        unsafe {
            if !self.adv.is_null() {
                FreeLibrary(self.adv);
            }
            if !self.k32.is_null() {
                FreeLibrary(self.k32);
            }
        }
    }
}

#[cfg(windows)]
impl ScmApi {
    fn load() -> Result<Self, String> {
        unsafe {
            let adv = LoadLibraryA(c"advapi32.dll".as_ptr().cast::<u8>());
            let k32 = LoadLibraryA(c"kernel32.dll".as_ptr().cast::<u8>());
            if adv.is_null() || k32.is_null() {
                if !adv.is_null() {
                    FreeLibrary(adv);
                }
                if !k32.is_null() {
                    FreeLibrary(k32);
                }
                return Err("Failed to load Windows SCM libraries.".to_string());
            }

            let load_res = (|| -> Result<Self, String> {
                let p_open_scm = GetProcAddress(adv, c"OpenSCManagerW".as_ptr().cast::<u8>())
                    .ok_or_else(|| "OpenSCManagerW missing".to_string())?;
                let p_open_svc = GetProcAddress(adv, c"OpenServiceW".as_ptr().cast::<u8>())
                    .ok_or_else(|| "OpenServiceW missing".to_string())?;
                let p_close_svc = GetProcAddress(adv, c"CloseServiceHandle".as_ptr().cast::<u8>())
                    .ok_or_else(|| "CloseServiceHandle missing".to_string())?;
                let p_q_stat = GetProcAddress(adv, c"QueryServiceStatusEx".as_ptr().cast::<u8>())
                    .ok_or_else(|| "QueryServiceStatusEx missing".to_string())?;
                let p_q_cfg = GetProcAddress(adv, c"QueryServiceConfigW".as_ptr().cast::<u8>())
                    .ok_or_else(|| "QueryServiceConfigW missing".to_string())?;
                let p_q_cfg2 = GetProcAddress(adv, c"QueryServiceConfig2W".as_ptr().cast::<u8>())
                    .ok_or_else(|| "QueryServiceConfig2W missing".to_string())?;
                let p_ctrl = GetProcAddress(adv, c"ControlService".as_ptr().cast::<u8>())
                    .ok_or_else(|| "ControlService missing".to_string())?;
                let p_start = GetProcAddress(adv, c"StartServiceW".as_ptr().cast::<u8>())
                    .ok_or_else(|| "StartServiceW missing".to_string())?;
                let p_err = GetProcAddress(k32, c"GetLastError".as_ptr().cast::<u8>())
                    .ok_or_else(|| "GetLastError missing".to_string())?;

                Ok(Self {
                    adv,
                    k32,
                    open_scm: transmute(p_open_scm),
                    open_svc: transmute(p_open_svc),
                    close_svc: transmute(p_close_svc),
                    query_status_ex: transmute(p_q_stat),
                    query_config: transmute(p_q_cfg),
                    query_config2: transmute(p_q_cfg2),
                    control_svc: transmute(p_ctrl),
                    start_svc: transmute(p_start),
                    get_last_error: transmute(p_err),
                })
            })();

            if load_res.is_err() {
                FreeLibrary(adv);
                FreeLibrary(k32);
            }
            load_res
        }
    }

    fn query_service_snapshot(
        &self,
        scm: *mut c_void,
        name: &'static str,
    ) -> Result<WuServiceSnapshot, String> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let svc = (self.open_svc)(scm, wide.as_ptr(), 0x0004 | 0x0001);
            if svc.is_null() {
                let err = (self.get_last_error)();
                if err == 1060 {
                    return Ok(WuServiceSnapshot {
                        name,
                        exists: false,
                        was_running: false,
                        before_state_code: 0,
                        before_state_label: "NotInstalled".to_string(),
                        start_type_label: "N/A".to_string(),
                    });
                }
                return Err(format!("Failed to open service '{}' for query (Win32 error {}).", name, err));
            }

            let res = (|| -> Result<WuServiceSnapshot, String> {
                let state = self.query_live_state_handle(svc, name)?;
                let mut needed = 0u32;
                (self.query_config)(svc, std::ptr::null_mut(), 0, &mut needed);
                let mut start_type_label = "Unknown".to_string();
                if needed > 0 {
                    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
                    if (self.query_config)(svc, buf.as_mut_ptr() as *mut u8, (buf.len() * 8) as u32, &mut needed) != 0 {
                        let cfg = &*(buf.as_ptr() as *const ScmQueryServiceConfigW);
                        let mut delayed = false;
                        if cfg.start_type == 2 {
                            let mut d_buf = [0u8; 16];
                            let mut d_need = 0u32;
                            if (self.query_config2)(svc, 3, d_buf.as_mut_ptr(), d_buf.len() as u32, &mut d_need) != 0 {
                                let flag = i32::from_ne_bytes([d_buf[0], d_buf[1], d_buf[2], d_buf[3]]);
                                delayed = flag != 0;
                            }
                        }
                        start_type_label = scm_start_type_label(cfg.start_type, delayed).to_string();
                    }
                }

                Ok(WuServiceSnapshot {
                    name,
                    exists: true,
                    was_running: state == 4,
                    before_state_code: state,
                    before_state_label: scm_state_label(state).to_string(),
                    start_type_label,
                })
            })();

            (self.close_svc)(svc);
            res
        }
    }

    fn query_live_state(&self, scm: *mut c_void, name: &str) -> Result<Option<u32>, String> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let svc = (self.open_svc)(scm, wide.as_ptr(), 0x0004);
            if svc.is_null() {
                let err = (self.get_last_error)();
                if err == 1060 {
                    return Ok(None);
                }
                return Err(format!("Failed to query service '{}' (Win32 error {}).", name, err));
            }
            let res = self.query_live_state_handle(svc, name);
            (self.close_svc)(svc);
            res.map(Some)
        }
    }

    unsafe fn query_live_state_handle(&self, svc: *mut c_void, name: &str) -> Result<u32, String> {
        let mut status = ScmServiceStatusProcess {
            service_type: 0,
            current_state: 0,
            controls_accepted: 0,
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            check_point: 0,
            wait_hint: 0,
            process_id: 0,
            service_flags: 0,
        };
        let mut needed = 0u32;
        let ok = unsafe {
            (self.query_status_ex)(
                svc,
                0,
                &mut status as *mut ScmServiceStatusProcess as *mut u8,
                std::mem::size_of::<ScmServiceStatusProcess>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            let err = unsafe { (self.get_last_error)() };
            return Err(format!("QueryServiceStatusEx failed for '{}' (Win32 error {}).", name, err));
        }
        Ok(status.current_state)
    }

    fn stop_and_wait(&self, scm: *mut c_void, name: &str) -> Result<(), String> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let svc = (self.open_svc)(scm, wide.as_ptr(), 0x0004 | 0x0020);
            if svc.is_null() {
                let err = (self.get_last_error)();
                return Err(format!("Cannot open '{}' with stop rights (Win32 error {}).", name, err));
            }

            let res = (|| -> Result<(), String> {
                let mut ss = ScmServiceStatus {
                    service_type: 0,
                    current_state: 0,
                    controls_accepted: 0,
                    win32_exit_code: 0,
                    service_specific_exit_code: 0,
                    check_point: 0,
                    wait_hint: 0,
                };
                if (self.control_svc)(svc, 1, &mut ss) == 0 {
                    let err = (self.get_last_error)();
                    if err != 1062 {
                        return Err(format!("ControlService(STOP) failed for '{}' (Win32 error {}).", name, err));
                    }
                }

                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
                loop {
                    let state = self.query_live_state_handle(svc, name)?;
                    if state == 1 {
                        return Ok(());
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(format!(
                            "Timed out waiting for '{}' to stop (current SCM state: {}).",
                            name,
                            scm_state_label(state)
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
            })();

            (self.close_svc)(svc);
            res
        }
    }

    fn start_and_wait(&self, scm: *mut c_void, name: &str) -> Result<(), String> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let svc = (self.open_svc)(scm, wide.as_ptr(), 0x0004 | 0x0010);
            if svc.is_null() {
                let err = (self.get_last_error)();
                return Err(format!("Cannot open '{}' with start rights (Win32 error {}).", name, err));
            }

            let res = (|| -> Result<(), String> {
                if (self.start_svc)(svc, 0, std::ptr::null()) == 0 {
                    let err = (self.get_last_error)();
                    if err != 1056 {
                        return Err(format!("StartServiceW failed for '{}' (Win32 error {}).", name, err));
                    }
                }

                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
                loop {
                    let state = self.query_live_state_handle(svc, name)?;
                    if state == 4 {
                        return Ok(());
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(format!(
                            "Timed out waiting for '{}' to restart (current SCM state: {}).",
                            name,
                            scm_state_label(state)
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
            })();

            (self.close_svc)(svc);
            res
        }
    }
}

#[cfg(windows)]
fn active_wu_process_running() -> Option<String> {
    let Ok(mut sys) = System::new() else {
        return None;
    };
    sys.refresh_processes(ProcessesToUpdate::All, true);
    for proc_info in sys.processes().values() {
        let name = proc_info.name().to_string_lossy().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "tiworker.exe" | "mousocoreworker.exe" | "wuauclt.exe"
        ) {
            return Some(proc_info.name().to_string_lossy().into_owned());
        }
    }
    None
}

#[cfg(windows)]
fn clear_wu_download_cache(label: &str) -> QuickCleanDetachedResult {
    let mut audit_entries = Vec::new();

    let win_dir = match resolve_windows_dir() {
        Ok(p) => p,
        Err(err) => {
            audit_entries.push(QuickCleanAuditEntry {
                status: "ERR",
                category: "CLEAN",
                target: label.to_string(),
                detail: err.clone(),
            });
            return QuickCleanDetachedResult {
                id: QuickCleanId::ClearWuDownloadCache,
                status: "ERR",
                outcome: Err(err),
                audit_entries,
            };
        }
    };

    let download_dir = win_dir.join("SoftwareDistribution").join("Download");
    match fs::symlink_metadata(&download_dir) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) {
                let err = format!(
                    "Aborted for safety: {} is a symbolic link or reparse point.",
                    download_dir.display()
                );
                audit_entries.push(QuickCleanAuditEntry {
                    status: "ERR",
                    category: "CLEAN",
                    target: label.to_string(),
                    detail: err.clone(),
                });
                return QuickCleanDetachedResult {
                    id: QuickCleanId::ClearWuDownloadCache,
                    status: "ERR",
                    outcome: Err(err),
                    audit_entries,
                };
            }
            if !meta.is_dir() {
                let err = format!(
                    "Aborted: {} exists but is not a directory.",
                    download_dir.display()
                );
                audit_entries.push(QuickCleanAuditEntry {
                    status: "ERR",
                    category: "CLEAN",
                    target: label.to_string(),
                    detail: err.clone(),
                });
                return QuickCleanDetachedResult {
                    id: QuickCleanId::ClearWuDownloadCache,
                    status: "ERR",
                    outcome: Err(err),
                    audit_entries,
                };
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let msg = format!(
                "{} does not exist; nothing to clean.",
                download_dir.display()
            );
            audit_entries.push(QuickCleanAuditEntry {
                status: "OK",
                category: "CLEAN",
                target: label.to_string(),
                detail: msg.clone(),
            });
            return QuickCleanDetachedResult {
                id: QuickCleanId::ClearWuDownloadCache,
                status: "OK",
                outcome: Ok(msg),
                audit_entries,
            };
        }
        Err(e) => {
            let err = format!(
                "Failed to inspect {}: {}",
                download_dir.display(),
                e
            );
            audit_entries.push(QuickCleanAuditEntry {
                status: "ERR",
                category: "CLEAN",
                target: label.to_string(),
                detail: err.clone(),
            });
            return QuickCleanDetachedResult {
                id: QuickCleanId::ClearWuDownloadCache,
                status: "ERR",
                outcome: Err(err),
                audit_entries,
            };
        }
    }

    if let Some(proc_name) = active_wu_process_running() {
        let err = format!(
            "Aborted: active Windows Update / servicing process '{}' is running.",
            proc_name
        );
        audit_entries.push(QuickCleanAuditEntry {
            status: "ERR",
            category: "CLEAN",
            target: label.to_string(),
            detail: err.clone(),
        });
        return QuickCleanDetachedResult {
            id: QuickCleanId::ClearWuDownloadCache,
            status: "ERR",
            outcome: Err(err),
            audit_entries,
        };
    }

    let scm_api = match ScmApi::load() {
        Ok(api) => api,
        Err(err) => {
            audit_entries.push(QuickCleanAuditEntry {
                status: "ERR",
                category: "CLEAN",
                target: label.to_string(),
                detail: err.clone(),
            });
            return QuickCleanDetachedResult {
                id: QuickCleanId::ClearWuDownloadCache,
                status: "ERR",
                outcome: Err(err),
                audit_entries,
            };
        }
    };

    let scm = unsafe { (scm_api.open_scm)(std::ptr::null(), std::ptr::null(), 0x0001) };
    if scm.is_null() {
        let err = format!(
            "Failed to connect to Service Control Manager (Win32 error {}).",
            unsafe { (scm_api.get_last_error)() }
        );
        audit_entries.push(QuickCleanAuditEntry {
            status: "ERR",
            category: "CLEAN",
            target: label.to_string(),
            detail: err.clone(),
        });
        return QuickCleanDetachedResult {
            id: QuickCleanId::ClearWuDownloadCache,
            status: "ERR",
            outcome: Err(err),
            audit_entries,
        };
    }

    let result = (|| -> QuickCleanDetachedResult {
        if let Ok(Some(ti_state)) = scm_api.query_live_state(scm, "TrustedInstaller")
            && ti_state != 1 {
                let err = format!(
                    "Aborted: TrustedInstaller is currently {} (active Windows Update or servicing operation).",
                    scm_state_label(ti_state)
                );
                audit_entries.push(QuickCleanAuditEntry {
                    status: "ERR",
                    category: "CLEAN",
                    target: label.to_string(),
                    detail: err.clone(),
                });
                return QuickCleanDetachedResult {
                    id: QuickCleanId::ClearWuDownloadCache,
                    status: "ERR",
                    outcome: Err(err),
                    audit_entries,
                };
            }

        let wu_snap = match scm_api.query_service_snapshot(scm, "wuauserv") {
            Ok(s) => s,
            Err(err) => {
                audit_entries.push(QuickCleanAuditEntry {
                    status: "ERR",
                    category: "CLEAN",
                    target: label.to_string(),
                    detail: err.clone(),
                });
                return QuickCleanDetachedResult {
                    id: QuickCleanId::ClearWuDownloadCache,
                    status: "ERR",
                    outcome: Err(err),
                    audit_entries,
                };
            }
        };

        let bits_snap = match scm_api.query_service_snapshot(scm, "BITS") {
            Ok(s) => s,
            Err(err) => {
                audit_entries.push(QuickCleanAuditEntry {
                    status: "ERR",
                    category: "CLEAN",
                    target: label.to_string(),
                    detail: err.clone(),
                });
                return QuickCleanDetachedResult {
                    id: QuickCleanId::ClearWuDownloadCache,
                    status: "ERR",
                    outcome: Err(err),
                    audit_entries,
                };
            }
        };

        for snap in [&wu_snap, &bits_snap] {
            if snap.exists && !matches!(snap.before_state_code, 1 | 4) {
                let err = format!(
                    "Aborted: service '{}' is in '{}' state (Startup: {}). Clean only when services are cleanly Running or Stopped.",
                    snap.name, snap.before_state_label, snap.start_type_label
                );
                audit_entries.push(QuickCleanAuditEntry {
                    status: "ERR",
                    category: "CLEAN",
                    target: label.to_string(),
                    detail: err.clone(),
                });
                return QuickCleanDetachedResult {
                    id: QuickCleanId::ClearWuDownloadCache,
                    status: "ERR",
                    outcome: Err(err),
                    audit_entries,
                };
            }
        }

        let mut stopped_by_us: Vec<&'static str> = Vec::new();
        for snap in [&wu_snap, &bits_snap] {
            if snap.exists && snap.was_running {
                if let Err(stop_err) = scm_api.stop_and_wait(scm, snap.name) {
                    let mut rollback_notes = Vec::new();
                    for prev_name in &stopped_by_us {
                        if let Err(rb_err) = scm_api.start_and_wait(scm, prev_name) {
                            rollback_notes.push(format!("{}: {}", prev_name, rb_err));
                        }
                    }
                    let err = if rollback_notes.is_empty() {
                        format!(
                            "Aborted before deleting files: failed to stop '{}': {}",
                            snap.name, stop_err
                        )
                    } else {
                        format!(
                            "Aborted before deleting files: failed to stop '{}': {} (rollback errors: {})",
                            snap.name,
                            stop_err,
                            rollback_notes.join("; ")
                        )
                    };
                    audit_entries.push(QuickCleanAuditEntry {
                        status: "ERR",
                        category: "CLEAN",
                        target: label.to_string(),
                        detail: err.clone(),
                    });
                    return QuickCleanDetachedResult {
                        id: QuickCleanId::ClearWuDownloadCache,
                        status: "ERR",
                        outcome: Err(err),
                        audit_entries,
                    };
                }
                stopped_by_us.push(snap.name);
            }
        }

        let mut stats = SafeCleanStats::default();
        remove_dir_contents_safely(&download_dir, &mut stats);

        let mut restore_errors = Vec::new();
        let mut service_summaries = Vec::new();
        for snap in [&wu_snap, &bits_snap] {
            if !snap.exists {
                service_summaries.push(format!("{}=NotInstalled", snap.name));
                continue;
            }
            if snap.was_running
                && let Err(err) = scm_api.start_and_wait(scm, snap.name)
            {
                restore_errors.push(format!("{}: {}", snap.name, err));
            }
            let after_label = match scm_api.query_live_state(scm, snap.name) {
                Ok(Some(code)) => scm_state_label(code).to_string(),
                Ok(None) => "NotInstalled".to_string(),
                Err(_) => "QueryFailed".to_string(),
            };
            service_summaries.push(format!(
                "{}({}): {} -> {}",
                snap.name, snap.start_type_label, snap.before_state_label, after_label
            ));
        }

        let freed_mb = stats.freed_bytes as f64 / (1024.0 * 1024.0);
        let summary = format!(
            "WU Download cache ({}) — Files deleted: {}, Dirs deleted: {}, Freed: {:.2} MB, Skipped: {}, Failed: {}. Services: [{}]. Note: Windows may re-download incomplete updates.",
            download_dir.display(),
            stats.files_deleted,
            stats.dirs_deleted,
            freed_mb,
            stats.skipped_count,
            stats.failed_count,
            service_summaries.join(", ")
        );

        if !restore_errors.is_empty() {
            let err = format!(
                "{} CRITICAL: Failed to restore running service(s): {}",
                summary,
                restore_errors.join("; ")
            );
            audit_entries.push(QuickCleanAuditEntry {
                status: "ERR",
                category: "CLEAN",
                target: label.to_string(),
                detail: err.clone(),
            });
            return QuickCleanDetachedResult {
                id: QuickCleanId::ClearWuDownloadCache,
                status: "ERR",
                outcome: Err(err),
                audit_entries,
            };
        }

        let status = if stats.failed_count > 0 || stats.skipped_count > 0 {
            "WARN"
        } else {
            "OK"
        };
        audit_entries.push(QuickCleanAuditEntry {
            status,
            category: "CLEAN",
            target: label.to_string(),
            detail: summary.clone(),
        });

        QuickCleanDetachedResult {
            id: QuickCleanId::ClearWuDownloadCache,
            status,
            outcome: Ok(summary),
            audit_entries,
        }
    })();

    unsafe {
        (scm_api.close_svc)(scm);
    }

    result
}

#[cfg(not(windows))]
fn clear_wu_download_cache(label: &str) -> QuickCleanDetachedResult {
    let err = "Windows only".to_string();
    QuickCleanDetachedResult {
        id: QuickCleanId::ClearWuDownloadCache,
        status: "ERR",
        outcome: Err(err.clone()),
        audit_entries: vec![QuickCleanAuditEntry {
            status: "ERR",
            category: "CLEAN",
            target: label.to_string(),
            detail: err,
        }],
    }
}

fn remove_uwp_packages(packages: &[&str]) -> Result<String, String> {
    if packages.is_empty() {
        return Ok("No packages specified.".to_string());
    }

    let mut script = String::from("$removed = 0; $errs = @(); ");
    for pkg in packages {
        script.push_str(&format!(
            "$pkgs = Get-AppxPackage -AllUsers '*{pkg}*' -ErrorAction SilentlyContinue; \
             foreach ($p in $pkgs) {{ try {{ Remove-AppxPackage -Package $p.PackageFullName -AllUsers -ErrorAction Stop; $removed++ }} catch {{ $errs += $_.Exception.Message }} }}; \
             $provs = Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -like '*{pkg}*' }}; \
             foreach ($pr in $provs) {{ try {{ Remove-AppxProvisionedPackage -Online -PackageName $pr.PackageName -ErrorAction Stop | Out-Null; $removed++ }} catch {{ $errs += $_.Exception.Message }} }}; ",
            pkg = pkg
        ));
    }
    script.push_str("Write-Output \"REMOVED=$removed;ERRS=$($errs.Count)\"; if ($errs.Count -gt 0 -and $removed -eq 0) { Write-Error ($errs -join '; '); exit 1 }");

    let out = run_hidden(
        "powershell.exe",
        &["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script],
    )?;
    let trimmed = out.trim();
    if trimmed.contains("ERRS=0") {
        if trimmed.contains("REMOVED=0") {
            Ok("No matching UWP packages were installed.".to_string())
        } else {
            Ok(format!("Package cleanup completed ({}).", trimmed))
        }
    } else if trimmed.contains("ERRS=") {
        Err(format!("Partial UWP cleanup completed with errors ({}).", trimmed))
    } else {
        Ok(format!("Package cleanup completed ({}).", trimmed))
    }
}

fn remove_onedrive() -> Result<String, String> {
    let _ = run_hidden("taskkill.exe", &["/F", "/IM", "OneDrive.exe"]);
    let win_dir = resolve_windows_dir()
        .unwrap_or_else(|_| PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string())));
    let syswow = win_dir.join("SysWOW64\\OneDriveSetup.exe");
    let sys32 = win_dir.join("System32\\OneDriveSetup.exe");

    let installer = if syswow.is_file() {
        syswow
    } else if sys32.is_file() {
        sys32
    } else {
        return Ok("OneDrive installer not found on this system.".to_string());
    };

    let inst_str = installer.to_string_lossy().into_owned();
    run_hidden(&inst_str, &["/uninstall"])?;
    Ok("OneDrive uninstaller completed.".to_string())
}

fn create_restore_point() -> Result<String, String> {
    let subkey_path = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore";
    let val_name = "SystemRestorePointCreationFrequency";
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    let prev_val: Option<RegValue<'static>> = match hklm.open_subkey_with_flags(subkey_path, KEY_READ) {
        Ok(k) => match k.get_raw_value(val_name) {
            Ok(v) => Some(RegValue {
                vtype: v.vtype,
                bytes: Cow::Owned(v.bytes.into_owned()),
            }),
            Err(_) => None,
        },
        Err(_) => None,
    };

    if let Ok((k, _)) = hklm.create_subkey(subkey_path) {
        let _ = k.set_value(val_name, &0u32);
    }

    let script = "Enable-ComputerRestore -Drive \"$env:SystemDrive\\\" -ErrorAction SilentlyContinue; Checkpoint-Computer -Description 'sudo tweak Backup' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop";
    let ps_res = run_hidden(
        "powershell.exe",
        &["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
    );

    if let Ok(k) = hklm.open_subkey_with_flags(subkey_path, KEY_WRITE) {
        match prev_val {
            Some(v) => {
                let _ = k.set_raw_value(val_name, &v);
            }
            None => {
                let _ = k.delete_value(val_name);
            }
        }
    }

    ps_res?;
    Ok("System restore point created successfully (frequency policy restored).".to_string())
}

fn remove_edge() -> Result<String, String> {
    let mut candidates = Vec::new();
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
        candidates.push(PathBuf::from(pf86).join("Microsoft\\Edge\\Application"));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        candidates.push(PathBuf::from(pf).join("Microsoft\\Edge\\Application"));
    }

    let mut setup_path = None;
    for base in candidates {
        if let Ok(entries) = fs::read_dir(&base) {
            for entry in entries.flatten() {
                let candidate = entry.path().join("Installer\\setup.exe");
                if candidate.is_file() {
                    setup_path = Some(candidate);
                    break;
                }
            }
        }
        if setup_path.is_some() {
            break;
        }
    }

    let Some(setup) = setup_path else {
        return Ok("Microsoft Edge installer not found (WebView2 untouched).".to_string());
    };

    let _ = run_hidden("taskkill.exe", &["/F", "/IM", "msedge.exe"]);

    let setup_str = setup.to_string_lossy().into_owned();
    let mut cmd = Command::new(&setup_str);
    cmd.args([
        "--uninstall",
        "--system-level",
        "--verbose-logging",
        "--force-uninstall",
    ]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd.output().map_err(|e| e.to_string())?;
    if output.status.success() || output.status.code() == Some(19) {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok((key, _)) = hklm.create_subkey("SOFTWARE\\Microsoft\\EdgeUpdate") {
            let _ = key.set_value("DoNotUpdateToEdgeWithChromium", &1u32);
        }
        Ok("Microsoft Edge uninstalled (WebView2 kept) and auto-reinstall blocked.".to_string())
    } else {
        Err(format!(
            "Edge uninstaller returned code {:?}; update block policy was not applied.",
            output.status.code()
        ))
    }
}


fn is_safe_cleanup_root(path: &Path) -> bool {
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    let norm = canon.to_string_lossy().trim_end_matches('\\').to_ascii_lowercase();
    if norm.len() <= 5 {
        return false;
    }
    for env_key in ["SystemDrive", "SystemRoot", "WINDIR", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(val) = std::env::var(env_key)
            && let Ok(ev_canon) = fs::canonicalize(Path::new(&val))
        {
            let ev_norm = ev_canon.to_string_lossy().trim_end_matches('\\').to_ascii_lowercase();
            if norm == ev_norm {
                return false;
            }
        }
    }
    
    norm.ends_with("\\temp")
        || norm.ends_with("\\tmp")
        || norm.ends_with("\\d3dscache")
        || norm.ends_with("\\dxcache")
        || norm.ends_with("\\glcache")
}

fn clean_temp() -> (&'static str, Result<String, String>) {
    let mut stats = SafeCleanStats::default();

    if let Ok(user_temp) = std::env::var("TEMP") {
        let p = Path::new(&user_temp);
        if let Ok(meta) = fs::symlink_metadata(p)
            && meta.is_dir()
            && !is_reparse_or_symlink(&meta)
            && is_safe_cleanup_root(p)
        {
            remove_dir_contents_safely(p, &mut stats);
        }
    }
    if let Ok(win_dir) = resolve_windows_dir() {
        let win_temp = win_dir.join("Temp");
        if let Ok(meta) = fs::symlink_metadata(&win_temp)
            && meta.is_dir()
            && !is_reparse_or_symlink(&meta)
            && is_safe_cleanup_root(&win_temp)
        {
            remove_dir_contents_safely(&win_temp, &mut stats);
        }
    }

    let freed_mb = stats.freed_bytes as f64 / (1024.0 * 1024.0);
    let status = if stats.failed_count > 0 || stats.skipped_count > 0 {
        "WARN"
    } else {
        "OK"
    };
    (
        status,
        Ok(format!(
            "Temp cleanup — Files: {}, Dirs: {}, Freed: {:.2} MB, Skipped/Locked: {}, Failed: {}.",
            stats.files_deleted,
            stats.dirs_deleted,
            freed_mb,
            stats.skipped_count,
            stats.failed_count
        )),
    )
}

fn clear_shader_cache() -> (&'static str, Result<String, String>) {
    let mut stats = SafeCleanStats::default();
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local_app);
        let dirs = [
            base.join("D3DSCache"),
            base.join("NVIDIA\\DXCache"),
            base.join("NVIDIA\\GLCache"),
            base.join("AMD\\DxCache"),
        ];
        for d in &dirs {
            if let Ok(meta) = fs::symlink_metadata(d)
                && meta.is_dir()
                && !is_reparse_or_symlink(&meta)
                && is_safe_cleanup_root(d)
            {
                remove_dir_contents_safely(d, &mut stats);
            }
        }
    }
    let freed_mb = stats.freed_bytes as f64 / (1024.0 * 1024.0);
    let status = if stats.failed_count > 0 || stats.skipped_count > 0 {
        "WARN"
    } else {
        "OK"
    };
    (
        status,
        Ok(format!(
            "Shader cache — Files: {}, Dirs: {}, Freed: {:.2} MB, Skipped/Locked: {}, Failed: {}.",
            stats.files_deleted,
            stats.dirs_deleted,
            freed_mb,
            stats.skipped_count,
            stats.failed_count
        )),
    )
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn is_locked_io_error(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(32) | Some(33))
}

fn remove_dir_contents_safely(dir: &Path, stats: &mut SafeCleanStats) {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(err) => {
            if err.kind() != ErrorKind::NotFound {
                stats.failed_count += 1;
            }
            return;
        }
    };

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                stats.failed_count += 1;
                continue;
            }
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                if err.kind() != ErrorKind::NotFound {
                    stats.failed_count += 1;
                }
                continue;
            }
        };

        if is_reparse_or_symlink(&meta) {
            stats.skipped_count += 1;
            continue;
        }

        if meta.is_dir() {
            remove_dir_contents_safely(&path, stats);
            match fs::remove_dir(&path) {
                Ok(()) => stats.dirs_deleted += 1,
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) if is_locked_io_error(&err) => stats.skipped_count += 1,
                Err(_) => stats.failed_count += 1,
            }
        } else {
            let len = meta.len();
            match fs::remove_file(&path) {
                Ok(()) => {
                    stats.files_deleted += 1;
                    stats.freed_bytes = stats.freed_bytes.saturating_add(len);
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) if is_locked_io_error(&err) => stats.skipped_count += 1,
                Err(_) => stats.failed_count += 1,
            }
        }
    }
}

fn flush_dns() -> Result<String, String> {
    run_hidden("ipconfig.exe", &["/flushdns"])?;
    Ok("DNS resolver cache flushed.".to_string())
}

fn restart_explorer() -> Result<String, String> {
    let _ = run_hidden("taskkill.exe", &["/F", "/IM", "explorer.exe"]);
    let exp_path = resolve_windows_dir()
        .unwrap_or_else(|_| PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string())))
        .join("explorer.exe");
    Command::new(exp_path)
        .spawn()
        .map_err(|e| format!("Failed to relaunch explorer.exe: {}", e))?;
    Ok("Windows Explorer shell restarted.".to_string())
}

fn disable_hibernation() -> Result<String, String> {
    run_hidden("powercfg.exe", &["/h", "off"])?;
    Ok("Hibernation disabled and hiberfil.sys removed (Fast Startup also disabled).".to_string())
}

fn extract_guid(line: &str) -> Option<String> {
    for tok in line.split_whitespace() {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '-');
        if clean.len() == 36 && clean.chars().filter(|&c| c == '-').count() == 4 {
            return Some(clean.to_string());
        }
    }
    None
}

fn enable_ultimate_performance() -> Result<String, String> {
    if let Ok(list_out) = run_hidden("powercfg.exe", &["/list"]) {
        for line in list_out.lines() {
            if line.to_ascii_lowercase().contains("ultimate performance")
                && let Some(existing_guid) = extract_guid(line)
            {
                run_hidden("powercfg.exe", &["/setactive", &existing_guid])?;
                return Ok("Existing Ultimate Performance power plan activated.".to_string());
            }
        }
    }

    if let Ok(out) = run_hidden(
        "powercfg.exe",
        &["-duplicatescheme", "e9a42b02-d5df-448d-aa00-03f14749eb61"],
    )
        && let Some(clean_guid) = extract_guid(&out) {
            run_hidden("powercfg.exe", &["/setactive", &clean_guid])?;
            return Ok("Ultimate Performance power plan activated.".to_string());
        }

    run_hidden(
        "powercfg.exe",
        &["/setactive", "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"],
    )?;
    Ok("Ultimate Performance unavailable; High Performance power plan activated instead.".to_string())
}