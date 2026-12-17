use std::collections::HashMap;
use std::process::Command;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{GetLastError, ERROR_MORE_DATA};
#[cfg(windows)]
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_CONTINUE_PENDING,
    SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATE_ALL, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_WIN32,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SERVICES_REG_PATH: &str = "SYSTEM\\CurrentControlSet\\Services";

const PROTECTED_SERVICES: &[&str] = &[
    "rpcss",
    "dcomlaunch",
    "lsm",
    "samss",
    "windefend",
    "bfe",
    "mpssvc",
    "dhcp",
    "dnscache",
    "nsi",
    "power",
    "plugplay",
    "profsvc",
    "usermanager",
    "schedule",
    "eventlog",
    "cryptsvc",
    "keyiso",
    "audioendpointbuilder",
    "audiosrv",
    "gpsvc",
    "staterepository",
    "appxsvc",
    "winmgmt",
    "coremessagingregistrar",
    "brokerinfrastructure",
    "systemeventsbroker",
    "textinputmanagementservice",
    "mdcoresvc",
    "securityhealthservice",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceCategory {
    TelemetryAndAi,
    XboxAndGaming,
    PrintersAndScanners,
    PhoneAndDevices,
    NetworkAndRemote,
    SystemAndEnterprise,
}

impl ServiceCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::TelemetryAndAi => "Telemetry & AI",
            Self::XboxAndGaming => "Xbox & Gaming",
            Self::PrintersAndScanners => "Printers & Scanners",
            Self::PhoneAndDevices => "Phone & Devices",
            Self::NetworkAndRemote => "Network & Remote",
            Self::SystemAndEnterprise => "System & Enterprise",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsSupport {
    Win10And11,
    Win11Only,
}

impl OsSupport {
    pub fn label(self) -> &'static str {
        match self {
            Self::Win10And11 => "Win10/Win11",
            Self::Win11Only => "Win11",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImpactLevel {
    Low,
    Mid,
    High,
    VeryHigh,
}

impl ImpactLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Mid => "Mid",
            Self::High => "High",
            Self::VeryHigh => "Very High",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveState {
    Running,
    Stopped,
    StartPending,
    StopPending,
    ContinuePending,
    PausePending,
    Paused,
    Unknown,
}

impl LiveState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Stopped => "Stopped",
            Self::StartPending => "Starting",
            Self::StopPending => "Stopping",
            Self::ContinuePending => "Resuming",
            Self::PausePending => "Pausing",
            Self::Paused => "Paused",
            Self::Unknown => "Unknown",
        }
    }

    pub fn is_running(self) -> bool {
        matches!(self, Self::Running | Self::StartPending | Self::ContinuePending)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServicePreset {
    Minimal,
    Recommended,
    GamingOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartMode {
    Boot,
    System,
    Auto,
    DelayedAuto,
    Manual,
    Disabled,
    Unknown(u32),
    NotInstalled,
}

impl StartMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Boot => "Boot Driver",
            Self::System => "System Driver",
            Self::Auto => "Automatic",
            Self::DelayedAuto => "Auto (Delayed)",
            Self::Manual => "Manual",
            Self::Disabled => "Disabled",
            Self::Unknown(_) => "Unknown",
            Self::NotInstalled => "Not Installed",
        }
    }

    pub fn is_driver(self) -> bool {
        matches!(self, Self::Boot | Self::System | Self::Unknown(_))
    }

    pub fn sc_arg(self) -> Option<&'static str> {
        match self {
            Self::Auto => Some("auto"),
            Self::DelayedAuto => Some("delayed-auto"),
            Self::Manual => Some("demand"),
            Self::Disabled => Some("disabled"),
            Self::Boot | Self::System | Self::Unknown(_) | Self::NotInstalled => None,
        }
    }

    pub fn reg_dword(self) -> Option<u32> {
        match self {
            Self::Boot => Some(0),
            Self::System => Some(1),
            Self::Auto | Self::DelayedAuto => Some(2),
            Self::Manual => Some(3),
            Self::Disabled => Some(4),
            Self::Unknown(v) => Some(v),
            Self::NotInstalled => None,
        }
    }

    pub fn from_reg(start: u32, delayed: u32) -> Self {
        match start {
            0 => Self::Boot,
            1 => Self::System,
            2 if delayed == 1 => Self::DelayedAuto,
            2 => Self::Auto,
            3 => Self::Manual,
            4 => Self::Disabled,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Clone, Debug)]
pub struct InstalledService {
    pub name: String,
    pub display_name: String,
    pub live_state: LiveState,
    pub start_mode: StartMode,
    pub selected: bool,
}

#[derive(Clone, Debug)]
pub struct ServiceEntry {
    pub name: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    pub category: ServiceCategory,
    pub os_support: OsSupport,
    pub impact: ImpactLevel,
    pub recommended: StartMode,
    pub gaming_target: Option<StartMode>,
    pub minimal_target: Option<StartMode>,
    pub per_user: bool,
    pub current: StartMode,
    pub target: StartMode,
    pub live_state: LiveState,
    pub selected: bool,
}

struct ServiceSpec {
    name: &'static str,
    display_name: &'static str,
    description: &'static str,
    category: ServiceCategory,
    os_support: OsSupport,
    impact: ImpactLevel,
    recommended: StartMode,
    gaming_target: Option<StartMode>,
    minimal_target: Option<StartMode>,
    per_user: bool,
}

const SERVICE_CATALOG: &[ServiceSpec] = &[
    ServiceSpec {
        name: "DiagTrack",
        display_name: "Connected User Experiences & Telemetry",
        description: "Collects and uploads Windows diagnostic and usage telemetry.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: Some(StartMode::Disabled),
        per_user: false,
    },
    ServiceSpec {
        name: "dmwappushservice",
        display_name: "WAP Push Message Routing",
        description: "Routes device management and telemetry push messages.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: Some(StartMode::Disabled),
        per_user: false,
    },
    ServiceSpec {
        name: "WSAIFabricSvc",
        display_name: "Windows AI Components Host",
        description: "Hosts Copilot+ and Recall AI workloads; can consume heavy RAM.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win11Only,
        impact: ImpactLevel::Low,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "wuqisvc",
        display_name: "Microsoft Usage & Quality Insights",
        description: "Generates usage quality insights introduced in Windows 11 26H2.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win11Only,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: Some(StartMode::Disabled),
        per_user: false,
    },
    ServiceSpec {
        name: "InventorySvc",
        display_name: "Inventory & Compatibility Appraisal",
        description: "Scans installed apps and hardware for compatibility telemetry.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: Some(StartMode::Disabled),
        per_user: false,
    },
    ServiceSpec {
        name: "WerSvc",
        display_name: "Windows Error Reporting",
        description: "Uploads crash dumps and application error reports.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: Some(StartMode::Disabled),
        per_user: false,
    },
    ServiceSpec {
        name: "DPS",
        display_name: "Diagnostic Policy Service",
        description: "Enables problem detection and troubleshooting for Windows components.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "WdiServiceHost",
        display_name: "Diagnostic Service Host",
        description: "Hosts local-service diagnostics triggered by DPS.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "WdiSystemHost",
        display_name: "Diagnostic System Host",
        description: "Hosts local-system diagnostics triggered by DPS.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "diagsvc",
        display_name: "Diagnostic Execution Service",
        description: "Executes automated troubleshooting actions.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "PcaSvc",
        display_name: "Program Compatibility Assistant",
        description: "Monitors legacy application compatibility.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "DusmSvc",
        display_name: "Data Usage Service",
        description: "Tracks per-app network data consumption.",
        category: ServiceCategory::TelemetryAndAi,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "XblAuthManager",
        display_name: "Xbox Live Auth Manager",
        description: "Handles Xbox Live and Game Pass sign-in tokens.",
        category: ServiceCategory::XboxAndGaming,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Manual),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "XblGameSave",
        display_name: "Xbox Live Game Save",
        description: "Syncs Xbox cloud save files.",
        category: ServiceCategory::XboxAndGaming,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Manual),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "XboxGipSvc",
        display_name: "Xbox Accessory Management",
        description: "Manages Xbox wireless controllers and accessories.",
        category: ServiceCategory::XboxAndGaming,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Manual),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "XboxNetApiSvc",
        display_name: "Xbox Live Networking Service",
        description: "Supports Xbox Live multiplayer networking.",
        category: ServiceCategory::XboxAndGaming,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Manual),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "BcastDVRUserService",
        display_name: "GameDVR & Broadcast User Service",
        description: "Background Game Bar recording and broadcast capture.",
        category: ServiceCategory::XboxAndGaming,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: true,
    },
    ServiceSpec {
        name: "CaptureService",
        display_name: "Game Bar Capture Service",
        description: "Supports background screen capture for Game Bar.",
        category: ServiceCategory::XboxAndGaming,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: true,
    },
    ServiceSpec {
        name: "Spooler",
        display_name: "Print Spooler",
        description: "Manages local, network, and Microsoft Print to PDF queues.",
        category: ServiceCategory::PrintersAndScanners,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::High,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "PrintNotify",
        display_name: "Printer Extensions & Notifications",
        description: "Shows custom printer dialog notifications.",
        category: ServiceCategory::PrintersAndScanners,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "PrintDeviceConfigurationService",
        display_name: "Print Device Configuration",
        description: "Configures printer device capabilities on Windows 11.",
        category: ServiceCategory::PrintersAndScanners,
        os_support: OsSupport::Win11Only,
        impact: ImpactLevel::Low,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "PrintScanBrokerService",
        display_name: "Print & Scan Broker",
        description: "Brokers print and scan jobs for UWP apps.",
        category: ServiceCategory::PrintersAndScanners,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "StiSvc",
        display_name: "Windows Image Acquisition (WIA)",
        description: "Provides image acquisition for physical scanners and cameras.",
        category: ServiceCategory::PrintersAndScanners,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "Fax",
        display_name: "Fax Service",
        description: "Enables sending and receiving faxes.",
        category: ServiceCategory::PrintersAndScanners,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "PhoneSvc",
        display_name: "Phone Service",
        description: "Manages telephony state on desktop devices.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "SmsRouter",
        display_name: "Windows SMS Router",
        description: "Routes SMS messages for cellular modems.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "McmSvc",
        display_name: "Mobile Connectivity Management",
        description: "Manages mobile broadband connectivity.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "MessagingService",
        display_name: "Messaging User Service",
        description: "Supports text messaging and related user apps.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: true,
    },
    ServiceSpec {
        name: "bthserv",
        display_name: "Bluetooth Support Service",
        description: "Required for pairing and using Bluetooth peripherals.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::High,
        recommended: StartMode::Manual,
        gaming_target: None,
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "BTAGService",
        display_name: "Bluetooth Audio Gateway",
        description: "Handles hands-free Bluetooth headset profiles.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: None,
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "lfsvc",
        display_name: "Geolocation Service",
        description: "Tracks physical location for Windows and Store apps.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "MapsBroker",
        display_name: "Downloaded Maps Manager",
        description: "Maintains offline Windows Maps downloads.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "SensorDataService",
        display_name: "Sensor Data Service",
        description: "Delivers hardware sensor data; unused on most desktops.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "SensorService",
        display_name: "Sensor Service",
        description: "Manages orientation and hardware sensors.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "SensrSvc",
        display_name: "Sensor Monitoring Service",
        description: "Monitors ambient light and motion sensors.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "WbioSrvc",
        display_name: "Windows Biometric Service",
        description: "Required for Windows Hello fingerprint and face sign-in.",
        category: ServiceCategory::PhoneAndDevices,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::High,
        recommended: StartMode::Manual,
        gaming_target: None,
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "RemoteRegistry",
        display_name: "Remote Registry",
        description: "Allows remote machines to edit the local registry; disable for security.",
        category: ServiceCategory::NetworkAndRemote,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: Some(StartMode::Disabled),
        per_user: false,
    },
    ServiceSpec {
        name: "RemoteAccess",
        display_name: "Routing & Remote Access",
        description: "Provides LAN/WAN routing services.",
        category: ServiceCategory::NetworkAndRemote,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: Some(StartMode::Disabled),
        per_user: false,
    },
    ServiceSpec {
        name: "SSDPSRV",
        display_name: "SSDP Discovery",
        description: "Discovers UPnP and media devices on the local network.",
        category: ServiceCategory::NetworkAndRemote,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "upnphost",
        display_name: "UPnP Device Host",
        description: "Allows UPnP devices to be hosted on this PC.",
        category: ServiceCategory::NetworkAndRemote,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "FDResPub",
        display_name: "Function Discovery Resource Publication",
        description: "Publishes this PC on the local network for file sharing.",
        category: ServiceCategory::NetworkAndRemote,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: None,
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "LanmanServer",
        display_name: "Server (SMB Sharing)",
        description: "Shares local folders and printers over the network.",
        category: ServiceCategory::NetworkAndRemote,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::High,
        recommended: StartMode::Manual,
        gaming_target: None,
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "TermService",
        display_name: "Remote Desktop Services",
        description: "Allows incoming Remote Desktop connections.",
        category: ServiceCategory::NetworkAndRemote,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::High,
        recommended: StartMode::Manual,
        gaming_target: None,
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "icssvc",
        display_name: "Windows Mobile Hotspot",
        description: "Provides Wi-Fi hotspot internet sharing.",
        category: ServiceCategory::NetworkAndRemote,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "SysMain",
        display_name: "SysMain (Superfetch)",
        description: "Preloads apps into RAM; often causes unnecessary disk activity on SSDs.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "WSearch",
        display_name: "Windows Search",
        description: "Indexes files in the background; noticeable CPU/disk usage.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::High,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "RetailDemo",
        display_name: "Retail Demo Service",
        description: "Controls store demo mode.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "wisvc",
        display_name: "Windows Insider Service",
        description: "Infrastructure for Windows Insider preview builds.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "edgeupdate",
        display_name: "Microsoft Edge Update Service",
        description: "Keeps Microsoft Edge updated in the background.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "edgeupdatem",
        display_name: "Microsoft Edge Update (Manual)",
        description: "Secondary updater trigger for Microsoft Edge.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "AppVClient",
        display_name: "Microsoft App-V Client",
        description: "Enterprise application virtualization client.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "UevAgentService",
        display_name: "User Experience Virtualization",
        description: "Enterprise roaming settings synchronization.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "shpamsvc",
        display_name: "Shared PC Account Manager",
        description: "Manages guest accounts on shared Education/Enterprise PCs.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "TrkWks",
        display_name: "Distributed Link Tracking Client",
        description: "Maintains NTFS shortcut links across network volumes.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "OneSyncSvc",
        display_name: "Sync Host",
        description: "Synchronizes Mail, Contacts, and Calendar accounts.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: true,
    },
    ServiceSpec {
        name: "CDPSvc",
        display_name: "Connected Devices Platform",
        description: "Handles Nearby Sharing and cross-device experiences.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "CDPUserSvc",
        display_name: "Connected Devices User Service",
        description: "Per-user session handler for Connected Devices Platform.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Mid,
        recommended: StartMode::Manual,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: true,
    },
    ServiceSpec {
        name: "WMPNetworkSvc",
        display_name: "Windows Media Player Sharing",
        description: "Shares media libraries over local network.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::Low,
        recommended: StartMode::Disabled,
        gaming_target: Some(StartMode::Disabled),
        minimal_target: None,
        per_user: false,
    },
    ServiceSpec {
        name: "wuauserv",
        display_name: "Windows Update",
        description: "Downloads and installs Windows updates; keep Manual unless pausing updates.",
        category: ServiceCategory::SystemAndEnterprise,
        os_support: OsSupport::Win10And11,
        impact: ImpactLevel::VeryHigh,
        recommended: StartMode::Manual,
        gaming_target: None,
        minimal_target: None,
        per_user: false,
    },
];

pub fn is_protected_service(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    PROTECTED_SERVICES.iter().any(|&p| p == low)
}

#[cfg(windows)]
struct ScHandleGuard(SC_HANDLE);

#[cfg(windows)]
impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

#[cfg(windows)]
fn map_scm_state(state: u32) -> LiveState {
    match state {
        SERVICE_RUNNING => LiveState::Running,
        SERVICE_STOPPED => LiveState::Stopped,
        SERVICE_START_PENDING => LiveState::StartPending,
        SERVICE_STOP_PENDING => LiveState::StopPending,
        SERVICE_CONTINUE_PENDING => LiveState::ContinuePending,
        SERVICE_PAUSE_PENDING => LiveState::PausePending,
        SERVICE_PAUSED => LiveState::Paused,
        _ => LiveState::Unknown,
    }
}

#[cfg(windows)]
fn query_scm_states() -> Result<HashMap<String, (String, LiveState)>, String> {
    let mut map = HashMap::new();
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if scm.is_null() {
        return Err(format!("OpenSCManagerW failed: {}", std::io::Error::last_os_error()));
    }
    let _guard = ScHandleGuard(scm);

    let mut resume_handle = 0u32;
    let mut buf: Vec<u64> = Vec::new();
    let mut safety_iters = 0usize;

    loop {
        safety_iters += 1;
        if safety_iters > 64 {
            return Err("EnumServicesStatusExW exceeded pagination limit".to_string());
        }

        let mut bytes_needed = 0u32;
        let mut services_returned = 0u32;

        let ok = unsafe {
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                if buf.is_empty() {
                    std::ptr::null_mut()
                } else {
                    buf.as_mut_ptr() as *mut u8
                },
                (buf.len() * 8) as u32,
                &mut bytes_needed,
                &mut services_returned,
                &mut resume_handle,
                std::ptr::null(),
            )
        };

        let last_err = if ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };

        if services_returned > 0 && !buf.is_empty() {
            let items = unsafe {
                std::slice::from_raw_parts(
                    buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                    services_returned as usize,
                )
            };
            for item in items {
                let name = unsafe { pwstr_to_string(item.lpServiceName) };
                let disp = unsafe { pwstr_to_string(item.lpDisplayName) };
                let state = map_scm_state(item.ServiceStatusProcess.dwCurrentState);
                map.insert(name.to_ascii_lowercase(), (disp, state));
            }
        }

        if ok != 0 {
            break;
        }

        if last_err == ERROR_MORE_DATA {
            let needed_u64 = (bytes_needed as usize).div_ceil(8).max(4096);
            if buf.len() < needed_u64 {
                buf.resize(needed_u64, 0u64);
            }
            continue;
        }

        return Err(format!("EnumServicesStatusExW failed (win32 error {})", last_err));
    }

    Ok(map)
}

#[cfg(not(windows))]
fn query_scm_states() -> Result<HashMap<String, (String, LiveState)>, String> {
    Ok(HashMap::new())
}

pub fn load_services() -> Vec<ServiceEntry> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let services_root = hklm.open_subkey_with_flags(SERVICES_REG_PATH, KEY_READ).ok();
    let scm_map = query_scm_states().ok();

    SERVICE_CATALOG
        .iter()
        .map(|spec| {
            let current = services_root
                .as_ref()
                .map(|root| read_start_mode(root, spec.name).0)
                .unwrap_or(StartMode::NotInstalled);

            let live_state = scm_map
                .as_ref()
                .map(|m| resolve_live_state(m, spec.name, spec.per_user))
                .unwrap_or(LiveState::Unknown);

            ServiceEntry {
                name: spec.name,
                display_name: spec.display_name,
                description: spec.description,
                category: spec.category,
                os_support: spec.os_support,
                impact: spec.impact,
                recommended: spec.recommended,
                gaming_target: spec.gaming_target,
                minimal_target: spec.minimal_target,
                per_user: spec.per_user,
                current,
                target: current,
                live_state,
                selected: false,
            }
        })
        .collect()
}

pub fn refresh_services(entries: &mut [ServiceEntry]) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let services_root = hklm.open_subkey_with_flags(SERVICES_REG_PATH, KEY_READ).ok();
    let scm_map = query_scm_states().ok();

    for entry in entries.iter_mut() {
        entry.current = services_root
            .as_ref()
            .map(|root| read_start_mode(root, entry.name).0)
            .unwrap_or(StartMode::NotInstalled);
        entry.live_state = scm_map
            .as_ref()
            .map(|m| resolve_live_state(m, entry.name, entry.per_user))
            .unwrap_or(LiveState::Unknown);
    }
}

pub fn enumerate_all_installed_services() -> Vec<InstalledService> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let services_root = hklm.open_subkey_with_flags(SERVICES_REG_PATH, KEY_READ).ok();
    let scm_map = match query_scm_states() {
        Ok(m) => m,
        Err(_) => return Vec::new(),
    };
    let all_reg_keys: Vec<String> = services_root
        .as_ref()
        .map(|root| root.enum_keys().filter_map(Result::ok).collect())
        .unwrap_or_default();

    let mut list: Vec<InstalledService> = scm_map
        .into_iter()
        .map(|(low_name, (display_name, live_state))| {
            let actual_name = all_reg_keys
                .iter()
                .find(|k| k.to_ascii_lowercase() == low_name)
                .cloned()
                .unwrap_or(low_name);
            let start_mode = services_root
                .as_ref()
                .map(|root| read_start_mode(root, &actual_name).0)
                .unwrap_or(StartMode::NotInstalled);
            InstalledService {
                name: actual_name,
                display_name,
                live_state,
                start_mode,
                selected: false,
            }
        })
        .collect();

    list.sort_by_key(|a| a.name.to_ascii_lowercase());
    list
}

fn resolve_live_state(
    scm_map: &HashMap<String, (String, LiveState)>,
    name: &str,
    per_user: bool,
) -> LiveState {
    let low = name.to_ascii_lowercase();
    if let Some((_, state)) = scm_map.get(&low) {
        return *state;
    }
    if per_user {
        let prefix = format!("{}_", low);
        for (k, (_, state)) in scm_map {
            if k.starts_with(&prefix) {
                return *state;
            }
        }
    }
    LiveState::Stopped
}

fn read_start_mode(root: &RegKey, service_name: &str) -> (StartMode, u32, u32) {
    let subkey = match root.open_subkey_with_flags(service_name, KEY_READ) {
        Ok(k) => k,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (StartMode::NotInstalled, 3, 0);
        }
        Err(_) => {
            return (StartMode::Unknown(u32::MAX), 0, 0);
        }
    };
    let Ok(start) = subkey.get_value::<u32, _>("Start") else {
        return (StartMode::Unknown(u32::MAX), 0, 0);
    };
    let delayed: u32 = subkey.get_value("DelayedAutostart").unwrap_or(0);
    (StartMode::from_reg(start, delayed), start, delayed)
}

pub fn apply_preset(entries: &mut [ServiceEntry], preset: ServicePreset) {
    for entry in entries.iter_mut() {
        if entry.current == StartMode::NotInstalled || entry.current.is_driver() {
            entry.selected = false;
            continue;
        }
        let next = match preset {
            ServicePreset::Minimal => entry.minimal_target,
            ServicePreset::Recommended => Some(entry.recommended),
            ServicePreset::GamingOnly => entry.gaming_target,
        };
        if let Some(mode) = next {
            entry.target = mode;
            entry.selected = true;
        } else {
            entry.selected = false;
            entry.target = entry.current;
        }
    }
}

pub fn apply_and_stop_selected(
    entries: &mut [ServiceEntry],
    backup: &mut crate::workspace::BackupStore,
    audit: &mut crate::workspace::AuditSession,
) -> (usize, usize) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let services_root = hklm.open_subkey_with_flags(SERVICES_REG_PATH, KEY_READ).ok();
    let all_keys: Vec<String> = services_root
        .as_ref()
        .map(|k| k.enum_keys().filter_map(Result::ok).collect())
        .unwrap_or_default();
    let scm_map = query_scm_states().ok();

    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for entry in entries.iter_mut() {
        if entry.current == StartMode::NotInstalled || entry.current.is_driver() {
            continue;
        }
        let changed = entry.target != entry.current;
        if !entry.selected && !changed {
            continue;
        }
        if is_protected_service(entry.name) {
            audit.push("SKIP", "SERVICE", entry.name, "Protected OS service");
            continue;
        }

        let Some(sc_arg) = entry.target.sc_arg() else {
            continue;
        };

        let mut targets = vec![entry.name.to_string()];
        if entry.per_user {
            let prefix = format!("{}_", entry.name);
            for k in &all_keys {
                if k.starts_with(&prefix) {
                    targets.push(k.clone());
                }
            }
        }

        let prev_label = entry.current.label();
        let mut last_err = None;
        let mut warnings = Vec::new();

        for svc_name in &targets {
            if let Some(root) = &services_root {
                let (mode, start_dw, delayed_dw) = read_start_mode(root, svc_name);
                if mode == StartMode::NotInstalled || mode.is_driver() {
                    continue;
                }
                let was_running = scm_map
                    .as_ref()
                    .and_then(|m| m.get(&svc_name.to_ascii_lowercase()))
                    .map(|(_, st)| st.is_running());
                backup.record_service_with_state_if_absent(svc_name, start_dw, delayed_dw, was_running);
                // Write-ahead persistence BEFORE modifying service config.
                if let Err(err) = crate::workspace::persist_backup_or_err(backup) {
                    last_err = Some(format!("Write-ahead backup failed for '{}': {}", svc_name, err));
                    continue;
                }
            }
            if let Err(err) = configure_service(svc_name, sc_arg, entry.target) {
                last_err = Some(err);
                continue;
            }
            if matches!(entry.target, StartMode::Disabled | StartMode::Manual)
                && let Err(stop_err) = stop_service_cmd(svc_name)
            {
                warnings.push(format!("stop '{}' failed: {}", svc_name, stop_err));
            }
        }

        match last_err {
            None => {
                entry.current = entry.target;
                entry.selected = false;
                ok_count += 1;
                if warnings.is_empty() {
                    audit.push(
                        "OK",
                        "SERVICE",
                        entry.name,
                        &format!("{} -> {} (Stop issued)", prev_label, entry.target.label()),
                    );
                } else {
                    audit.push(
                        "WARN",
                        "SERVICE",
                        entry.name,
                        &format!("{} -> {} ({})", prev_label, entry.target.label(), warnings.join("; ")),
                    );
                }
            }
            Some(err) => {
                err_count += 1;
                audit.push("ERR", "SERVICE", entry.name, &err);
            }
        }
    }

    refresh_services(entries);
    (ok_count, err_count)
}

pub fn stop_selected(
    entries: &mut [ServiceEntry],
    audit: &mut crate::workspace::AuditSession,
) -> (usize, usize) {
    control_selected(entries, false, audit)
}

pub fn run_selected(
    entries: &mut [ServiceEntry],
    audit: &mut crate::workspace::AuditSession,
) -> (usize, usize) {
    control_selected(entries, true, audit)
}

fn control_selected(
    entries: &mut [ServiceEntry],
    start: bool,
    audit: &mut crate::workspace::AuditSession,
) -> (usize, usize) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let all_keys: Vec<String> = hklm
        .open_subkey_with_flags(SERVICES_REG_PATH, KEY_READ)
        .map(|k| k.enum_keys().filter_map(Result::ok).collect())
        .unwrap_or_default();

    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for entry in entries.iter_mut() {
        if !entry.selected || entry.current == StartMode::NotInstalled || entry.current.is_driver() {
            continue;
        }
        if !start && is_protected_service(entry.name) {
            audit.push("SKIP", "SERVICE", entry.name, "Protected OS service");
            continue;
        }

        let mut targets = vec![entry.name.to_string()];
        if entry.per_user {
            let prefix = format!("{}_", entry.name);
            for k in &all_keys {
                if k.starts_with(&prefix) {
                    targets.push(k.clone());
                }
            }
        }

        let mut last_err = None;
        for svc_name in &targets {
            let res = if start {
                start_service_cmd(svc_name)
            } else {
                stop_service_cmd(svc_name)
            };
            if let Err(e) = res {
                last_err = Some(e);
            }
        }

        let verb = if start { "Started" } else { "Stopped" };
        match last_err {
            None => {
                ok_count += 1;
                audit.push("OK", "SERVICE", entry.name, verb);
            }
            Some(err) => {
                err_count += 1;
                audit.push("ERR", "SERVICE", entry.name, &err);
            }
        }
    }

    refresh_services(entries);
    (ok_count, err_count)
}

pub fn revert_selected(
    entries: &mut [ServiceEntry],
    backup: &mut crate::workspace::BackupStore,
    audit: &mut crate::workspace::AuditSession,
) -> (usize, usize) {
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for entry in entries.iter_mut() {
        if !entry.selected {
            continue;
        }
        let Some(saved) = backup.services.get(entry.name).cloned() else {
            audit.push("SKIP", "REVERT_SVC", entry.name, "No backup entry found");
            continue;
        };
        let orig_mode = StartMode::from_reg(saved.start, saved.delayed);
        let Some(sc_arg) = orig_mode.sc_arg() else {
            audit.push("SKIP", "REVERT_SVC", entry.name, "Cannot restore driver/unknown start mode via sc.exe");
            continue;
        };

        match configure_service(entry.name, sc_arg, orig_mode) {
            Ok(()) => {
                let mut runtime_note = String::new();
                if saved.was_running == Some(true)
                    || (saved.was_running.is_none()
                        && matches!(orig_mode, StartMode::Auto | StartMode::DelayedAuto))
                {
                    if let Err(start_err) = start_service_cmd(entry.name) {
                        runtime_note = format!(" (start warning: {})", start_err);
                    }
                } else if saved.was_running == Some(false)
                    && let Err(stop_err) = stop_service_cmd(entry.name)
                {
                    runtime_note = format!(" (stop warning: {})", stop_err);
                }
                entry.current = orig_mode;
                entry.target = orig_mode;
                entry.selected = false;
                backup.services.remove(entry.name);
                let _ = crate::workspace::persist_backup_or_err(backup);
                ok_count += 1;
                audit.push(
                    if runtime_note.is_empty() { "OK" } else { "WARN" },
                    "REVERT_SVC",
                    entry.name,
                    &format!("Restored to {}{}", orig_mode.label(), runtime_note),
                );
            }
            Err(err) => {
                err_count += 1;
                audit.push("ERR", "REVERT_SVC", entry.name, &err);
            }
        }
    }

    refresh_services(entries);
    (ok_count, err_count)
}

pub fn restore_all_services(
    entries: &mut [ServiceEntry],
    backup: &mut crate::workspace::BackupStore,
    audit: &mut crate::workspace::AuditSession,
) -> (usize, usize) {
    let keys: Vec<String> = backup.services.keys().cloned().collect();
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for name in keys {
        let Some(saved) = backup.services.get(&name).cloned() else {
            continue;
        };
        let orig_mode = StartMode::from_reg(saved.start, saved.delayed);
        let Some(sc_arg) = orig_mode.sc_arg() else {
            audit.push("SKIP", "RESTORE_SVC", &name, "Cannot restore driver/unknown start mode via sc.exe");
            continue;
        };
        match configure_service(&name, sc_arg, orig_mode) {
            Ok(()) => {
                let mut runtime_note = String::new();
                if saved.was_running == Some(true)
                    || (saved.was_running.is_none()
                        && matches!(orig_mode, StartMode::Auto | StartMode::DelayedAuto))
                {
                    if let Err(start_err) = start_service_cmd(&name) {
                        runtime_note = format!(" (start warning: {})", start_err);
                    }
                } else if saved.was_running == Some(false)
                    && let Err(stop_err) = stop_service_cmd(&name)
                {
                    runtime_note = format!(" (stop warning: {})", stop_err);
                }
                backup.services.remove(&name);
                let _ = crate::workspace::persist_backup_or_err(backup);
                ok_count += 1;
                audit.push(
                    if runtime_note.is_empty() { "OK" } else { "WARN" },
                    "RESTORE_SVC",
                    &name,
                    &format!("Restored to {}{}", orig_mode.label(), runtime_note),
                );
            }
            Err(err) => {
                err_count += 1;
                audit.push("ERR", "RESTORE_SVC", &name, &err);
            }
        }
    }

    for entry in entries.iter_mut() {
        entry.selected = false;
    }
    refresh_services(entries);
    for entry in entries.iter_mut() {
        entry.target = entry.current;
    }
    (ok_count, err_count)
}

fn system32_sc_path() -> std::path::PathBuf {
    let root = std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .unwrap_or_else(|_| "C:\\Windows".to_string());
    let candidate = std::path::PathBuf::from(root).join("System32").join("sc.exe");
    if candidate.is_file() {
        candidate
    } else {
        std::path::PathBuf::from("sc.exe")
    }
}

pub fn configure_service(name: &str, sc_arg: &str, mode: StartMode) -> Result<(), String> {
    if mode.is_driver() {
        return Err(format!("Refusing to modify driver service '{}' start mode", name));
    }
    let mut cmd = Command::new(system32_sc_path());
    cmd.args(["config", name, "start=", sc_arg]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd.output().map_err(|e| e.to_string())?;
    if output.status.success() {
        return Ok(());
    }

    if let Some(dword) = mode.reg_dword() {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let path = format!("{}\\{}", SERVICES_REG_PATH, name);
        if let Ok(key) = hklm.open_subkey_with_flags(&path, KEY_WRITE)
            && key.set_value("Start", &dword).is_ok()
        {
            let delayed = if mode == StartMode::DelayedAuto { 1u32 } else { 0u32 };
            if let Err(del_err) = key.set_value("DelayedAutostart", &delayed) {
                return Err(format!(
                    "Start value written via registry fallback, but DelayedAutostart failed: {}",
                    del_err
                ));
            }
            return Ok(());
        }
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if !stderr.is_empty() { stderr } else { stdout };
    Err(if detail.is_empty() {
        format!("exit code {:?}", output.status.code())
    } else {
        detail
    })
}

pub fn stop_service_cmd(name: &str) -> Result<(), String> {
    let mut cmd = Command::new(system32_sc_path());
    cmd.args(["stop", name]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let output = cmd.output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    if output.status.success() || stdout.contains("1062") {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout.trim().to_string() };
        Err(detail)
    }
}

pub fn start_service_cmd(name: &str) -> Result<(), String> {
    let mut cmd = Command::new(system32_sc_path());
    cmd.args(["start", name]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let output = cmd.output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    if output.status.success() || stdout.contains("1056") {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout.trim().to_string() };
        Err(detail)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_mode_preserves_drivers() {
        assert_eq!(StartMode::from_reg(0, 0), StartMode::Boot);
        assert_eq!(StartMode::from_reg(1, 0), StartMode::System);
        assert!(StartMode::Boot.is_driver());
        assert!(StartMode::System.is_driver());
        assert_eq!(StartMode::Boot.sc_arg(), None);
        assert_eq!(StartMode::System.sc_arg(), None);
        assert_eq!(StartMode::from_reg(2, 1), StartMode::DelayedAuto);
        assert_eq!(StartMode::from_reg(2, 0), StartMode::Auto);
        assert_eq!(StartMode::from_reg(3, 0), StartMode::Manual);
        assert_eq!(StartMode::from_reg(4, 0), StartMode::Disabled);
        assert_eq!(StartMode::from_reg(99, 0), StartMode::Unknown(99));
    }
}