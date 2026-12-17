use chrono::Local;
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::hint::black_box;
use std::io::{Read, Seek, SeekFrom, Write};
use std::mem::transmute;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};
use sysinfo::System;
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

use crate::workspace::benchmark_report_path;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE, HWND, LPARAM, LRESULT, WPARAM};
#[cfg(windows)]
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateSolidBrush, DeleteDC, DeleteObject,
    FillRect, GetDC, GetDeviceCaps, ReleaseDC, SelectObject, SRCCOPY, VREFRESH,
};
#[cfg(windows)]
use windows_sys::Win32::Graphics::OpenGL::{
    ChoosePixelFormat, SetPixelFormat, SwapBuffers, PIXELFORMATDESCRIPTOR,
};
#[cfg(windows)]
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryA};
#[cfg(windows)]
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetSystemMetrics,
    PeekMessageW, RegisterClassExW, SetForegroundWindow, TranslateMessage, UnregisterClassW,
    CS_HREDRAW, CS_OWNDC, CS_VREDRAW, MSG, PM_REMOVE, SM_CXSCREEN, SM_CYSCREEN, WM_CLOSE,
    WM_KEYDOWN, WNDCLASSEXW, WS_EX_TOPMOST, WS_POPUP, WS_VISIBLE,
};

#[derive(Clone, Debug)]
pub struct HardwareDiagnostics {
    pub cpu_name: String,
    pub logical_cores: usize,
    pub ram_total_mb: f64,
    pub ram_used_mb: f64,
    pub ram_avail_mb: f64,
    pub ram_percent: u32,
    pub gpu_name: String,
    pub gpu_driver: String,
    pub gpu_vram_mb: u64,
    pub display_width: i32,
    pub display_height: i32,
    pub refresh_hz: i32,
    pub directx: String,
    pub opengl_supported: bool,
    pub opengl_version: String,
    pub opengl_renderer: String,
    pub vulkan_supported: bool,
    pub vulkan_version: String,
    pub vulkan_device: String,
    pub timer_res_ms: f64,
}

#[derive(Clone, Debug)]
pub struct CpuBenchResult {
    pub single_ms: f64,
    pub single_mops: f64,
    pub single_score: u32,
    pub multi_ms: f64,
    pub multi_mops: f64,
    pub multi_score: u32,
}

#[derive(Clone, Debug)]
pub struct RamBenchResult {
    pub bandwidth_gbps: f64,
    pub l1_latency_ns: f64,
    pub ram_latency_ns: f64,
    pub score: u32,
}

#[derive(Clone, Debug)]
pub struct LatencyBenchResult {
    pub timer_res_ms: f64,
    pub min_us: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
    pub wakeup_p50_us: f64,
    pub wakeup_p99_us: f64,
    pub rating: &'static str,
    pub score: u32,
}

#[derive(Clone, Debug)]
pub struct DiskBenchResult {
    pub rand_read_mbps: f64,
    pub rand_write_mbps: f64,
    pub avg_io_us: f64,
    pub score: u32,
}

#[derive(Clone, Debug)]
pub struct GpuBenchResult {
    pub backend: String,
    pub frames: usize,
    pub avg_fps: f64,
    pub one_percent_low: f64,
    pub zero_one_percent_low: f64,
    pub avg_frametime_ms: f64,
    pub p99_frametime_ms: f64,
    pub score: u32,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct BenchmarkSuite {
    pub timestamp: String,
    pub hardware: HardwareDiagnostics,
    pub cpu: CpuBenchResult,
    pub ram: RamBenchResult,
    pub latency: LatencyBenchResult,
    pub disk: DiskBenchResult,
    pub gpu: GpuBenchResult,
    pub overall_score: u32,
}

#[cfg(windows)]
struct PriorityGuard {
    prev_priority_class: u32,
    prev_thread_priority: i32,
    prev_affinity: usize,
}

#[cfg(windows)]
impl PriorityGuard {
    fn enter(pin_core_zero: bool) -> Self {
        unsafe {
            let k32 = LoadLibraryA(c"kernel32.dll".as_ptr().cast::<u8>());
            let mut prev_priority_class = 0u32;
            let mut prev_thread_priority = 0i32;
            let mut prev_affinity = 0usize;
            if !k32.is_null() {
                if let (Some(p_proc), Some(p_get_prio), Some(p_set_prio)) = (
                    GetProcAddress(k32, c"GetCurrentProcess".as_ptr().cast::<u8>()),
                    GetProcAddress(k32, c"GetPriorityClass".as_ptr().cast::<u8>()),
                    GetProcAddress(k32, c"SetPriorityClass".as_ptr().cast::<u8>()),
                ) {
                    let get_proc: unsafe extern "system" fn() -> *mut c_void = transmute(p_proc);
                    let get_prio: unsafe extern "system" fn(*mut c_void) -> u32 = transmute(p_get_prio);
                    let set_prio: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                        transmute(p_set_prio);
                    let h_proc = get_proc();
                    prev_priority_class = get_prio(h_proc);
                    let _ = set_prio(h_proc, 0x0000_0080);
                }
                if let (Some(p_thr), Some(p_get_tprio), Some(p_set_tprio), Some(p_set_aff)) = (
                    GetProcAddress(k32, c"GetCurrentThread".as_ptr().cast::<u8>()),
                    GetProcAddress(k32, c"GetThreadPriority".as_ptr().cast::<u8>()),
                    GetProcAddress(k32, c"SetThreadPriority".as_ptr().cast::<u8>()),
                    GetProcAddress(k32, c"SetThreadAffinityMask".as_ptr().cast::<u8>()),
                ) {
                    let get_thr: unsafe extern "system" fn() -> *mut c_void = transmute(p_thr);
                    let get_tprio: unsafe extern "system" fn(*mut c_void) -> i32 = transmute(p_get_tprio);
                    let set_tprio: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
                        transmute(p_set_tprio);
                    let set_aff: unsafe extern "system" fn(*mut c_void, usize) -> usize =
                        transmute(p_set_aff);
                    let h_thr = get_thr();
                    prev_thread_priority = get_tprio(h_thr);
                    let _ = set_tprio(h_thr, 2);
                    if pin_core_zero {
                        prev_affinity = set_aff(h_thr, 1);
                    }
                }
                FreeLibrary(k32);
            }
            Self {
                prev_priority_class,
                prev_thread_priority,
                prev_affinity,
            }
        }
    }
}

#[cfg(windows)]
impl Drop for PriorityGuard {
    fn drop(&mut self) {
        unsafe {
            let k32 = LoadLibraryA(c"kernel32.dll".as_ptr().cast::<u8>());
            if !k32.is_null() {
                if self.prev_priority_class != 0
                    && let (Some(p_proc), Some(p_set_prio)) = (
                        GetProcAddress(k32, c"GetCurrentProcess".as_ptr().cast::<u8>()),
                        GetProcAddress(k32, c"SetPriorityClass".as_ptr().cast::<u8>()),
                    )
                {
                    let get_proc: unsafe extern "system" fn() -> *mut c_void = transmute(p_proc);
                    let set_prio: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                        transmute(p_set_prio);
                    let _ = set_prio(get_proc(), self.prev_priority_class);
                }
                if let (Some(p_thr), Some(p_set_tprio), Some(p_set_aff)) = (
                    GetProcAddress(k32, c"GetCurrentThread".as_ptr().cast::<u8>()),
                    GetProcAddress(k32, c"SetThreadPriority".as_ptr().cast::<u8>()),
                    GetProcAddress(k32, c"SetThreadAffinityMask".as_ptr().cast::<u8>()),
                ) {
                    let get_thr: unsafe extern "system" fn() -> *mut c_void = transmute(p_thr);
                    let set_tprio: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
                        transmute(p_set_tprio);
                    let set_aff: unsafe extern "system" fn(*mut c_void, usize) -> usize =
                        transmute(p_set_aff);
                    let h_thr = get_thr();
                    if self.prev_thread_priority != 0x7fff_ffff {
                        let _ = set_tprio(h_thr, self.prev_thread_priority);
                    }
                    if self.prev_affinity != 0 {
                        let _ = set_aff(h_thr, self.prev_affinity);
                    }
                }
                FreeLibrary(k32);
            }
        }
    }
}

#[cfg(not(windows))]
struct PriorityGuard;

#[cfg(not(windows))]
impl PriorityGuard {
    fn enter(_pin_core_zero: bool) -> Self {
        Self
    }
}

pub fn inspect_hardware() -> HardwareDiagnostics {
    let (cpu_name, logical_cores) = read_cpu_info();
    let (ram_total_mb, ram_used_mb, ram_avail_mb, ram_percent) = read_memory_info();
    let (gpu_name, gpu_driver, gpu_vram_mb) = read_gpu_registry();
    let (display_width, display_height, refresh_hz) = read_display_metrics();
    let directx = probe_directx();
    let (opengl_supported, opengl_version, opengl_renderer) = probe_opengl();
    let (vulkan_supported, vulkan_version, vulkan_device) = probe_vulkan();
    let timer_res_ms = query_timer_resolution_ms();

    HardwareDiagnostics {
        cpu_name,
        logical_cores,
        ram_total_mb,
        ram_used_mb,
        ram_avail_mb,
        ram_percent,
        gpu_name,
        gpu_driver,
        gpu_vram_mb,
        display_width,
        display_height,
        refresh_hz,
        directx,
        opengl_supported,
        opengl_version,
        opengl_renderer,
        vulkan_supported,
        vulkan_version,
        vulkan_device,
        timer_res_ms,
    }
}

pub fn run_full_suite() -> BenchmarkSuite {
    let hardware = inspect_hardware();
    let cpu = run_cpu_benchmark(hardware.logical_cores);
    let ram = run_ram_benchmark();
    let latency = run_latency_benchmark(hardware.timer_res_ms);
    let disk = run_disk_benchmark();
    let gpu = run_fullscreen_gpu_benchmark(4.0);

    let overall_score = ((cpu.single_score as f64) * 0.20
        + (cpu.multi_score as f64) * 0.25
        + (ram.score as f64) * 0.18
        + (latency.score as f64) * 0.15
        + (disk.score as f64) * 0.10
        + (gpu.score as f64) * 0.12)
        .round() as u32;

    BenchmarkSuite {
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        hardware,
        cpu,
        ram,
        latency,
        disk,
        gpu,
        overall_score,
    }
}

pub fn save_benchmark_report(
    suite: &BenchmarkSuite,
    baseline: Option<&BenchmarkSuite>,
) -> Result<PathBuf, String> {
    let path = benchmark_report_path();
    let mut out = String::new();

    out.push_str("================================================================================\n");
    out.push_str("  sudo tweak | PRO HARDWARE & LATENCY BENCHMARK REPORT\n");
    out.push_str(&format!(
        "  Generated: {}   |   Overall Score: {} pts\n",
        suite.timestamp, suite.overall_score
    ));
    out.push_str("================================================================================\n\n");

    out.push_str("[1] SYSTEM & HARDWARE SUMMARY\n");
    out.push_str(&format!(
        "  CPU          : {} ({} logical threads)\n",
        suite.hardware.cpu_name, suite.hardware.logical_cores
    ));
    out.push_str(&format!(
        "  RAM          : {:.0} MB Total | {:.0} MB Used ({}%) | {:.0} MB Free\n",
        suite.hardware.ram_total_mb,
        suite.hardware.ram_used_mb,
        suite.hardware.ram_percent,
        suite.hardware.ram_avail_mb
    ));
    out.push_str(&format!(
        "  GPU          : {} (Driver: {}, VRAM: {} MB)\n",
        suite.hardware.gpu_name, suite.hardware.gpu_driver, suite.hardware.gpu_vram_mb
    ));
    out.push_str(&format!(
        "  Display      : {}x{} @ {} Hz\n",
        suite.hardware.display_width, suite.hardware.display_height, suite.hardware.refresh_hz
    ));
    out.push_str(&format!("  DirectX      : {}\n", suite.hardware.directx));
    out.push_str(&format!(
        "  OpenGL       : {} ({}) [Supported: {}]\n",
        suite.hardware.opengl_version,
        suite.hardware.opengl_renderer,
        suite.hardware.opengl_supported
    ));
    out.push_str(&format!(
        "  Vulkan       : {} ({}) [Supported: {}]\n\n",
        suite.hardware.vulkan_version,
        suite.hardware.vulkan_device,
        suite.hardware.vulkan_supported
    ));

    out.push_str("[2] CPU COMPUTE BENCHMARK (Pinned + Warmed + High Priority)\n");
    out.push_str(&format!(
        "  Single-Core  : {} pts  ({:.1} ms | {:.1} M ops/sec)\n",
        suite.cpu.single_score, suite.cpu.single_ms, suite.cpu.single_mops
    ));
    out.push_str(&format!(
        "  Multi-Core   : {} pts  ({:.1} ms | {:.1} M ops/sec across {} threads)\n\n",
        suite.cpu.multi_score,
        suite.cpu.multi_ms,
        suite.cpu.multi_mops,
        suite.hardware.logical_cores
    ));

    out.push_str("[3] MEMORY & CACHE BENCHMARK\n");
    out.push_str(&format!(
        "  Bandwidth    : {:.2} GB/s (64 MB sequential copy)\n",
        suite.ram.bandwidth_gbps
    ));
    out.push_str(&format!(
        "  L1 Latency   : {:.2} ns   |   DRAM Pointer-Chase: {:.2} ns  ({} pts)\n\n",
        suite.ram.l1_latency_ns, suite.ram.ram_latency_ns, suite.ram.score
    ));

    out.push_str("[4] KERNEL TIMER & OS SCHEDULER LATENCY\n");
    out.push_str(&format!(
        "  Timer Res    : {:.3} ms\n",
        suite.latency.timer_res_ms
    ));
    out.push_str(&format!(
        "  Sleep Jitter : Min {:.1} | P50 {:.1} | P95 {:.1} | P99 {:.1} | Max {:.1} us\n",
        suite.latency.min_us,
        suite.latency.p50_us,
        suite.latency.p95_us,
        suite.latency.p99_us,
        suite.latency.max_us
    ));
    out.push_str(&format!(
        "  Thread Wakeup: P50 {:.2} us | P99 {:.2} us\n",
        suite.latency.wakeup_p50_us, suite.latency.wakeup_p99_us
    ));
    out.push_str(&format!(
        "  Rating       : {} ({} pts)\n\n",
        suite.latency.rating, suite.latency.score
    ));

    out.push_str("[5] STORAGE 4K RANDOM I/O BENCHMARK\n");
    out.push_str(&format!(
        "  4K Read      : {:.2} MB/s | 4K Write: {:.2} MB/s | Avg I/O: {:.1} us ({} pts)\n\n",
        suite.disk.rand_read_mbps,
        suite.disk.rand_write_mbps,
        suite.disk.avg_io_us,
        suite.disk.score
    ));

    out.push_str("[6] GPU & FRAME-PACING BENCHMARK\n");
    if let Some(err) = &suite.gpu.error {
        out.push_str(&format!("  Status       : {}\n\n", err));
    } else {
        out.push_str(&format!("  Backend      : {}\n", suite.gpu.backend));
        out.push_str(&format!(
            "  Framerate    : {:.1} Avg FPS | {:.1} 1% Low | {:.1} 0.1% Low ({} frames)\n",
            suite.gpu.avg_fps,
            suite.gpu.one_percent_low,
            suite.gpu.zero_one_percent_low,
            suite.gpu.frames
        ));
        out.push_str(&format!(
            "  Frame Time   : {:.2} ms Avg | {:.2} ms P99 | Score: {} pts\n\n",
            suite.gpu.avg_frametime_ms, suite.gpu.p99_frametime_ms, suite.gpu.score
        ));
    }

    if let Some(base) = baseline {
        out.push_str("[7] BASELINE COMPARISON (Current vs Saved Baseline)\n");
        out.push_str(&format!(
            "  Overall      : {:+} pts\n",
            suite.overall_score as i64 - base.overall_score as i64
        ));
        out.push_str(&format!(
            "  CPU Single   : {:+} pts | Multi: {:+} pts\n",
            suite.cpu.single_score as i64 - base.cpu.single_score as i64,
            suite.cpu.multi_score as i64 - base.cpu.multi_score as i64
        ));
        out.push_str(&format!(
            "  RAM Bandw.   : {:+.2} GB/s | DRAM Latency: {:+.2} ns\n",
            suite.ram.bandwidth_gbps - base.ram.bandwidth_gbps,
            suite.ram.ram_latency_ns - base.ram.ram_latency_ns
        ));
        out.push_str(&format!(
            "  Wakeup P99   : {:+.2} us | Jitter P99: {:+.1} us (negative = faster)\n",
            suite.latency.wakeup_p99_us - base.latency.wakeup_p99_us,
            suite.latency.p99_us - base.latency.p99_us
        ));
        out.push_str(&format!(
            "  Disk 4K Read : {:+.2} MB/s\n",
            suite.disk.rand_read_mbps - base.disk.rand_read_mbps
        ));
        out.push_str(&format!(
            "  GPU Score    : {:+} pts (1% Low: {:+.1} FPS)\n",
            suite.gpu.score as i64 - base.gpu.score as i64,
            suite.gpu.one_percent_low - base.gpu.one_percent_low
        ));
        out.push_str(&format!(
            "  RAM Used     : {:+.1} MB\n\n",
            suite.hardware.ram_used_mb - base.hardware.ram_used_mb
        ));
    }

    out.push_str("================================================================================\n");
    fs::write(&path, out).map_err(|e| e.to_string())?;
    Ok(path)
}

fn read_cpu_info() -> (String, usize) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let name = hklm
        .open_subkey("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0")
        .and_then(|k| k.get_value::<String, _>("ProcessorNameString"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "Unknown Processor".to_string());
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    (name, cores)
}

fn read_memory_info() -> (f64, f64, f64, u32) {
    let Ok(mut sys) = System::new() else {
        return (0.0, 0.0, 0.0, 0);
    };
    sys.refresh_memory();
    let total = sys.total_memory() as f64 / (1024.0 * 1024.0);
    let used = sys.used_memory() as f64 / (1024.0 * 1024.0);
    let avail = (total - used).max(0.0);
    let pct = if total > 0.0 {
        ((used / total) * 100.0).round() as u32
    } else {
        0
    };
    (total, used, avail, pct)
}

fn read_gpu_registry() -> (String, String, u64) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let base = "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    let mut name = "Unknown Graphics Adapter".to_string();
    let mut driver = "N/A".to_string();
    let mut vram_mb = 0u64;

    for sub in ["0000", "0001", "0002"] {
        let path = format!("{}\\{}", base, sub);
        let Ok(key) = hklm.open_subkey(&path) else {
            continue;
        };
        if let Ok(desc) = key.get_value::<String, _>("DriverDesc") {
            let trimmed = desc.trim().to_string();
            if !trimmed.is_empty() {
                name = trimmed;
            }
        }
        if let Ok(ver) = key.get_value::<String, _>("DriverVersion") {
            driver = ver.trim().to_string();
        }
        if let Ok(qw) = key.get_value::<u64, _>("HardwareInformation.qwMemorySize") {
            vram_mb = qw / (1024 * 1024);
        } else if let Ok(dw) = key.get_value::<u32, _>("HardwareInformation.MemorySize") {
            vram_mb = (dw as u64) / (1024 * 1024);
        }
        if !name.to_ascii_lowercase().contains("basic display") {
            break;
        }
    }

    (name, driver, vram_mb)
}

#[cfg(windows)]
fn read_display_metrics() -> (i32, i32, i32) {
    unsafe {
        let w = GetSystemMetrics(SM_CXSCREEN).max(800);
        let h = GetSystemMetrics(SM_CYSCREEN).max(600);
        let hdc = GetDC(std::ptr::null_mut());
        let hz = if !hdc.is_null() {
            let rate = GetDeviceCaps(hdc, VREFRESH as i32);
            ReleaseDC(std::ptr::null_mut(), hdc);
            if rate > 1 { rate } else { 60 }
        } else {
            60
        };
        (w, h, hz)
    }
}

#[cfg(not(windows))]
fn read_display_metrics() -> (i32, i32, i32) {
    (1920, 1080, 60)
}

#[cfg(windows)]
fn query_timer_resolution_ms() -> f64 {
    unsafe {
        let ntdll = LoadLibraryA(c"ntdll.dll".as_ptr().cast::<u8>());
        if ntdll.is_null() {
            return 15.625;
        }
        let proc = GetProcAddress(ntdll, c"NtQueryTimerResolution".as_ptr().cast::<u8>());
        let res = if let Some(p) = proc {
            let func: unsafe extern "system" fn(*mut u32, *mut u32, *mut u32) -> i32 = transmute(p);
            let mut min_r = 0u32;
            let mut max_r = 0u32;
            let mut cur_r = 0u32;
            if func(&mut min_r, &mut max_r, &mut cur_r) == 0 {
                (cur_r as f64) / 10_000.0
            } else {
                15.625
            }
        } else {
            15.625
        };
        FreeLibrary(ntdll);
        res
    }
}

#[cfg(not(windows))]
fn query_timer_resolution_ms() -> f64 {
    15.625
}

#[cfg(windows)]
fn release_com(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    unsafe {
        let vtbl = *(ptr as *const *const *const c_void);
        let release_fn: unsafe extern "system" fn(*mut c_void) -> u32 = transmute(*vtbl.add(2));
        release_fn(ptr);
    }
}

#[cfg(windows)]
fn probe_directx() -> String {
    unsafe {
        let mut dx12_ready = false;
        let d3d12 = LoadLibraryA(c"d3d12.dll".as_ptr().cast::<u8>());
        if !d3d12.is_null() {
            if let Some(p) = GetProcAddress(d3d12, c"D3D12CreateDevice".as_ptr().cast::<u8>()) {
                let func: unsafe extern "system" fn(*mut c_void, u32, *const u8, *mut *mut c_void) -> i32 =
                    transmute(p);
                let iid: [u8; 16] = [
                    0xF1, 0x19, 0x98, 0x18, 0xB6, 0x1D, 0x57, 0x4B,
                    0xBE, 0x54, 0x18, 0x21, 0x33, 0x9B, 0x85, 0xF7,
                ];
                let hr = func(std::ptr::null_mut(), 0xB000, iid.as_ptr(), std::ptr::null_mut());
                dx12_ready = hr == 0 || hr == 1;
            }
            FreeLibrary(d3d12);
        }

        let d3d11 = LoadLibraryA(c"d3d11.dll".as_ptr().cast::<u8>());
        if d3d11.is_null() {
            return "Unavailable".to_string();
        }
        let result = if let Some(p) = GetProcAddress(d3d11, c"D3D11CreateDevice".as_ptr().cast::<u8>()) {
            let func: unsafe extern "system" fn(
                *mut c_void,
                i32,
                *mut c_void,
                u32,
                *const u32,
                u32,
                u32,
                *mut *mut c_void,
                *mut u32,
                *mut *mut c_void,
            ) -> i32 = transmute(p);
            let levels: [u32; 7] = [0xC100, 0xC000, 0xB100, 0xB000, 0xA100, 0xA000, 0x9300];
            let mut out_fl = 0u32;
            let mut dev: *mut c_void = std::ptr::null_mut();
            let mut ctx: *mut c_void = std::ptr::null_mut();

            let mut mode = "Hardware";
            let mut hr = func(
                std::ptr::null_mut(),
                1,
                std::ptr::null_mut(),
                0,
                levels.as_ptr(),
                7,
                7,
                &mut dev,
                &mut out_fl,
                &mut ctx,
            );
            if hr != 0 {
                mode = "WARP Software";
                hr = func(
                    std::ptr::null_mut(),
                    5,
                    std::ptr::null_mut(),
                    0,
                    levels.as_ptr(),
                    7,
                    7,
                    &mut dev,
                    &mut out_fl,
                    &mut ctx,
                );
            }
            if hr == 0 {
                release_com(ctx);
                release_com(dev);
                let fl = match out_fl {
                    0xC100 => "DirectX 12 (FL 12_1)",
                    0xC000 => "DirectX 12 (FL 12_0)",
                    0xB100 => "DirectX 11.1 (FL 11_1)",
                    0xB000 => "DirectX 11 (FL 11_0)",
                    0xA100 => "DirectX 10.1 (FL 10_1)",
                    0xA000 => "DirectX 10 (FL 10_0)",
                    _ => "DirectX 9/10",
                };
                if dx12_ready {
                    format!("{} [{}] | D3D12 Ready", fl, mode)
                } else {
                    format!("{} [{}]", fl, mode)
                }
            } else {
                "Unavailable".to_string()
            }
        } else {
            "Unavailable".to_string()
        };
        FreeLibrary(d3d11);
        result
    }
}

#[cfg(not(windows))]
fn probe_directx() -> String {
    "Unavailable".to_string()
}

#[cfg(windows)]
unsafe extern "system" fn dummy_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

#[cfg(windows)]
fn probe_opengl() -> (bool, String, String) {
    unsafe {
        let gl_dll = LoadLibraryA(c"opengl32.dll".as_ptr().cast::<u8>());
        if gl_dll.is_null() {
            return (false, "Unavailable".to_string(), "N/A".to_string());
        }

        let Some(p_create) = GetProcAddress(gl_dll, c"wglCreateContext".as_ptr().cast::<u8>()) else {
            FreeLibrary(gl_dll);
            return (false, "Unavailable".to_string(), "N/A".to_string());
        };
        let Some(p_make) = GetProcAddress(gl_dll, c"wglMakeCurrent".as_ptr().cast::<u8>()) else {
            FreeLibrary(gl_dll);
            return (false, "Unavailable".to_string(), "N/A".to_string());
        };
        let Some(p_del) = GetProcAddress(gl_dll, c"wglDeleteContext".as_ptr().cast::<u8>()) else {
            FreeLibrary(gl_dll);
            return (false, "Unavailable".to_string(), "N/A".to_string());
        };
        let Some(p_str) = GetProcAddress(gl_dll, c"glGetString".as_ptr().cast::<u8>()) else {
            FreeLibrary(gl_dll);
            return (false, "Unavailable".to_string(), "N/A".to_string());
        };

        let wgl_create: unsafe extern "system" fn(*mut c_void) -> *mut c_void = transmute(p_create);
        let wgl_make: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 = transmute(p_make);
        let wgl_del: unsafe extern "system" fn(*mut c_void) -> i32 = transmute(p_del);
        let gl_get_str: unsafe extern "system" fn(u32) -> *const i8 = transmute(p_str);

        let hinst: HMODULE = GetModuleHandleW(std::ptr::null());
        let cls_w: Vec<u16> = "SudoTweakGLProbe\0".encode_utf16().collect();
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_OWNDC,
            lpfnWndProc: Some(dummy_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: cls_w.as_ptr(),
            hIconSm: std::ptr::null_mut(),
        };

        if RegisterClassExW(&wc) == 0 {
            FreeLibrary(gl_dll);
            return (false, "Context Failed".to_string(), "N/A".to_string());
        }

        let empty_w: [u16; 1] = [0];
        let hwnd = CreateWindowExW(
            0,
            cls_w.as_ptr(),
            empty_w.as_ptr(),
            0,
            0,
            0,
            16,
            16,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            UnregisterClassW(cls_w.as_ptr(), hinst);
            FreeLibrary(gl_dll);
            return (false, "Window Failed".to_string(), "N/A".to_string());
        }

        let hdc = GetDC(hwnd);
        let mut pfd: PIXELFORMATDESCRIPTOR = std::mem::zeroed();
        pfd.nSize = std::mem::size_of::<PIXELFORMATDESCRIPTOR>() as u16;
        pfd.nVersion = 1;
        pfd.dwFlags = 0x0004 | 0x0020 | 0x0001;
        pfd.cColorBits = 32;
        pfd.cDepthBits = 24;

        let mut out = (false, "Unavailable".to_string(), "N/A".to_string());
        let pf = ChoosePixelFormat(hdc, &pfd);
        if pf != 0 && SetPixelFormat(hdc, pf, &pfd) != 0 {
            let hglrc = wgl_create(hdc);
            if !hglrc.is_null() {
                wgl_make(hdc, hglrc);
                let ren_ptr = gl_get_str(0x1F01);
                let ver_ptr = gl_get_str(0x1F02);
                let ren = if !ren_ptr.is_null() {
                    std::ffi::CStr::from_ptr(ren_ptr).to_string_lossy().into_owned()
                } else {
                    "N/A".to_string()
                };
                let ver = if !ver_ptr.is_null() {
                    std::ffi::CStr::from_ptr(ver_ptr).to_string_lossy().into_owned()
                } else {
                    "N/A".to_string()
                };
                out = (true, ver, ren);
                wgl_make(std::ptr::null_mut(), std::ptr::null_mut());
                wgl_del(hglrc);
            }
        }

        ReleaseDC(hwnd, hdc);
        DestroyWindow(hwnd);
        UnregisterClassW(cls_w.as_ptr(), hinst);
        FreeLibrary(gl_dll);
        out
    }
}

#[cfg(not(windows))]
fn probe_opengl() -> (bool, String, String) {
    (false, "Unavailable".to_string(), "N/A".to_string())
}

#[repr(C)]
struct VkApplicationInfo {
    s_type: i32,
    p_next: *const c_void,
    p_application_name: *const i8,
    application_version: u32,
    p_engine_name: *const i8,
    engine_version: u32,
    api_version: u32,
}

#[repr(C)]
struct VkInstanceCreateInfo {
    s_type: i32,
    p_next: *const c_void,
    flags: u32,
    p_application_info: *const VkApplicationInfo,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const i8,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const i8,
}

#[repr(C)]
struct VkPhysicalDeviceProperties {
    api_version: u32,
    driver_version: u32,
    vendor_id: u32,
    device_id: u32,
    device_type: i32,
    device_name: [u8; 256],
    pipeline_cache_uuid: [u8; 16],
    padding: [u8; 1024],
}

#[cfg(windows)]
fn probe_vulkan() -> (bool, String, String) {
    unsafe {
        let vk = LoadLibraryA(c"vulkan-1.dll".as_ptr().cast::<u8>());
        if vk.is_null() {
            return (false, "Not Installed".to_string(), "N/A".to_string());
        }

        let Some(p_create) = GetProcAddress(vk, c"vkCreateInstance".as_ptr().cast::<u8>()) else {
            FreeLibrary(vk);
            return (false, "Probe Failed".to_string(), "N/A".to_string());
        };
        let Some(p_destroy) = GetProcAddress(vk, c"vkDestroyInstance".as_ptr().cast::<u8>()) else {
            FreeLibrary(vk);
            return (false, "Probe Failed".to_string(), "N/A".to_string());
        };
        let Some(p_enum) = GetProcAddress(vk, c"vkEnumeratePhysicalDevices".as_ptr().cast::<u8>()) else {
            FreeLibrary(vk);
            return (false, "Probe Failed".to_string(), "N/A".to_string());
        };
        let Some(p_props) = GetProcAddress(vk, c"vkGetPhysicalDeviceProperties".as_ptr().cast::<u8>()) else {
            FreeLibrary(vk);
            return (false, "Probe Failed".to_string(), "N/A".to_string());
        };

        let vk_create: unsafe extern "system" fn(*const VkInstanceCreateInfo, *const c_void, *mut *mut c_void) -> i32 =
            transmute(p_create);
        let vk_destroy: unsafe extern "system" fn(*mut c_void, *const c_void) = transmute(p_destroy);
        let vk_enum: unsafe extern "system" fn(*mut c_void, *mut u32, *mut *mut c_void) -> i32 =
            transmute(p_enum);
        let vk_props: unsafe extern "system" fn(*mut c_void, *mut VkPhysicalDeviceProperties) =
            transmute(p_props);

        let app_info = VkApplicationInfo {
            s_type: 0,
            p_next: std::ptr::null(),
            p_application_name: c"sudo_tweak".as_ptr(),
            application_version: 1,
            p_engine_name: c"sudo_tweak".as_ptr(),
            engine_version: 1,
            api_version: 1 << 22,
        };
        let create_info = VkInstanceCreateInfo {
            s_type: 1,
            p_next: std::ptr::null(),
            flags: 0,
            p_application_info: &app_info,
            enabled_layer_count: 0,
            pp_enabled_layer_names: std::ptr::null(),
            enabled_extension_count: 0,
            pp_enabled_extension_names: std::ptr::null(),
        };

        let mut instance: *mut c_void = std::ptr::null_mut();
        if vk_create(&create_info, std::ptr::null(), &mut instance) != 0 || instance.is_null() {
            FreeLibrary(vk);
            return (false, "No Compatible ICD".to_string(), "N/A".to_string());
        }

        let mut count = 0u32;
        vk_enum(instance, &mut count, std::ptr::null_mut());
        if count == 0 {
            vk_destroy(instance, std::ptr::null());
            FreeLibrary(vk);
            return (false, "0 Physical Devices".to_string(), "N/A".to_string());
        }

        let mut devices = vec![std::ptr::null_mut(); count as usize];
        vk_enum(instance, &mut count, devices.as_mut_ptr());

        let mut props: VkPhysicalDeviceProperties = std::mem::zeroed();
        vk_props(devices[0], &mut props);

        let api_v = props.api_version;
        let major = (api_v >> 22) & 0x7F;
        let minor = (api_v >> 12) & 0x3FF;
        let patch = api_v & 0xFFF;

        let end = props.device_name.iter().position(|&b| b == 0).unwrap_or(256);
        let dev_name = String::from_utf8_lossy(&props.device_name[..end]).trim().to_string();

        vk_destroy(instance, std::ptr::null());
        FreeLibrary(vk);

        (true, format!("Vulkan {}.{}.{}", major, minor, patch), dev_name)
    }
}

#[cfg(not(windows))]
fn probe_vulkan() -> (bool, String, String) {
    (false, "Unavailable".to_string(), "N/A".to_string())
}

fn cpu_burn_worker(iterations: u64) -> f64 {
    let mut acc = black_box(1.00013_f64);
    let mut state = black_box(0x9E37_79B9_u32);
    for i in 1..=iterations {
        state ^= (i as u32).wrapping_mul(2_654_435_761);
        state = state.rotate_left(13);
        let x = (i as f64) * 0.0017;
        acc += x.sin() * (x * 0.76).cos() + (((state & 0xFFFF) + 1) as f64).sqrt();
        if acc > 1e9 {
            acc *= 1e-6;
        }
    }
    black_box(acc)
}

fn run_cpu_benchmark(cores: usize) -> CpuBenchResult {
    let single_iters: u64 = 14_000_000;
    let multi_iters: u64 = 12_000_000;

    let (single_ms, single_mops, single_score) = {
        let _guard = PriorityGuard::enter(true);
        let _ = cpu_burn_worker(3_000_000);
        let t0 = Instant::now();
        let _ = cpu_burn_worker(single_iters);
        let sec = t0.elapsed().as_secs_f64().max(0.0001);
        let mops = (single_iters as f64 / sec) / 1_000_000.0;
        (sec * 1000.0, mops, (mops * 35.0) as u32)
    };

    let _guard = PriorityGuard::enter(false);
    let barrier = Arc::new(Barrier::new(cores));
    let start_slot = Arc::new(std::sync::Mutex::new(None::<Instant>));
    std::thread::scope(|s| {
        for _ in 0..cores {
            let b = Arc::clone(&barrier);
            let slot = Arc::clone(&start_slot);
            s.spawn(move || {
                let _ = cpu_burn_worker(1_500_000);
                let res = b.wait();
                if res.is_leader()
                    && let Ok(mut guard) = slot.lock()
                {
                    *guard = Some(Instant::now());
                }
                let _ = cpu_burn_worker(multi_iters);
            });
        }
    });
    let multi_sec = start_slot
        .lock()
        .ok()
        .and_then(|g| *g)
        .map(|t| t.elapsed().as_secs_f64())
        .unwrap_or(0.0001)
        .max(0.0001);
    let total_ops = (multi_iters as f64) * (cores as f64);
    let multi_mops = (total_ops / multi_sec) / 1_000_000.0;
    let multi_score = (multi_mops * 20.0) as u32;

    CpuBenchResult {
        single_ms,
        single_mops,
        single_score,
        multi_ms: multi_sec * 1000.0,
        multi_mops,
        multi_score,
    }
}

fn measure_pointer_chase_ns(elements: usize, hops: usize) -> f64 {
    let mut ring: Vec<usize> = (0..elements).collect();
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    for i in (1..elements).rev() {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let j = (rng as usize) % i;
        ring.swap(i, j);
    }

    let mut idx = black_box(0usize);
    for _ in 0..50_000 {
        idx = unsafe { *ring.get_unchecked(idx) };
    }

    let t0 = Instant::now();
    for _ in 0..hops {
        idx = unsafe { *ring.get_unchecked(idx) };
    }
    let elapsed_ns = t0.elapsed().as_secs_f64() * 1_000_000_000.0;
    black_box(idx);
    elapsed_ns / (hops as f64)
}

fn run_ram_benchmark() -> RamBenchResult {
    let _guard = PriorityGuard::enter(true);

    let chunk_bytes: usize = 64 * 1024 * 1024;
    let u64_len = chunk_bytes / 8;
    let passes: usize = 24;

    let src = vec![0x5A5A_5A5A_5A5A_5A5A_u64; u64_len];
    let mut dst = vec![0_u64; u64_len];

    dst.copy_from_slice(&src);
    black_box(&dst[0]);

    let t0 = Instant::now();
    for _ in 0..passes {
        dst.copy_from_slice(black_box(&src));
        black_box(dst[0]);
    }
    let elapsed = t0.elapsed().as_secs_f64().max(0.0001);
    let total_gb = ((chunk_bytes * passes) as f64) / (1024.0 * 1024.0 * 1024.0);
    let bandwidth_gbps = total_gb / elapsed;

    drop(src);
    drop(dst);

    let l1_latency_ns = measure_pointer_chase_ns(4096, 8_000_000);
    let ram_latency_ns = measure_pointer_chase_ns(16_777_216, 2_500_000);

    let bw_pts = bandwidth_gbps * 90.0;
    let lat_pts = 180_000.0 / ram_latency_ns.max(10.0);
    let score = (bw_pts + lat_pts).round() as u32;

    RamBenchResult {
        bandwidth_gbps,
        l1_latency_ns,
        ram_latency_ns,
        score,
    }
}

#[cfg(windows)]
fn measure_thread_wakeup_us() -> (f64, f64) {
    unsafe {
        let k32 = LoadLibraryA(c"kernel32.dll".as_ptr().cast::<u8>());
        if k32.is_null() {
            return (0.0, 0.0);
        }

        let (
            Some(p_create_evt),
            Some(p_set_evt),
            Some(p_wait),
            Some(p_close),
            Some(p_qpc),
            Some(p_qpf),
        ) = (
            GetProcAddress(k32, c"CreateEventW".as_ptr().cast::<u8>()),
            GetProcAddress(k32, c"SetEvent".as_ptr().cast::<u8>()),
            GetProcAddress(k32, c"WaitForSingleObject".as_ptr().cast::<u8>()),
            GetProcAddress(k32, c"CloseHandle".as_ptr().cast::<u8>()),
            GetProcAddress(k32, c"QueryPerformanceCounter".as_ptr().cast::<u8>()),
            GetProcAddress(k32, c"QueryPerformanceFrequency".as_ptr().cast::<u8>()),
        )
        else {
            FreeLibrary(k32);
            return (0.0, 0.0);
        };

        let create_event: unsafe extern "system" fn(*const c_void, i32, i32, *const u16) -> *mut c_void =
            transmute(p_create_evt);
        let set_event: unsafe extern "system" fn(*mut c_void) -> i32 = transmute(p_set_evt);
        let wait_single: unsafe extern "system" fn(*mut c_void, u32) -> u32 = transmute(p_wait);
        let close_handle: unsafe extern "system" fn(*mut c_void) -> i32 = transmute(p_close);
        let qpc: unsafe extern "system" fn(*mut i64) -> i32 = transmute(p_qpc);
        let qpf: unsafe extern "system" fn(*mut i64) -> i32 = transmute(p_qpf);

        let mut freq = 1i64;
        qpf(&mut freq);
        let freq_f = (freq.max(1)) as f64;

        let ev_ping = create_event(std::ptr::null(), 0, 0, std::ptr::null());
        let ev_pong = create_event(std::ptr::null(), 0, 0, std::ptr::null());
        if ev_ping.is_null() || ev_pong.is_null() {
            if !ev_ping.is_null() {
                close_handle(ev_ping);
            }
            if !ev_pong.is_null() {
                close_handle(ev_pong);
            }
            FreeLibrary(k32);
            return (0.0, 0.0);
        }

        let rounds = 400usize;
        let ping_addr = ev_ping as usize;
        let pong_addr = ev_pong as usize;
        let wait_addr = p_wait as usize;
        let set_addr = p_set_evt as usize;

        let worker = std::thread::spawn(move || {
            let wait_fn: unsafe extern "system" fn(*mut c_void, u32) -> u32 = transmute(wait_addr);
            let set_fn: unsafe extern "system" fn(*mut c_void) -> i32 = transmute(set_addr);
            let ping = ping_addr as *mut c_void;
            let pong = pong_addr as *mut c_void;
            for _ in 0..rounds {
                wait_fn(ping, 5000);
                set_fn(pong);
            }
        });

        let mut samples_us = Vec::with_capacity(rounds);
        for i in 0..rounds {
            let mut t0 = 0i64;
            let mut t1 = 0i64;
            qpc(&mut t0);
            set_event(ev_ping);
            wait_single(ev_pong, 5000);
            qpc(&mut t1);
            if i >= 20 {
                let half_trip_us = (((t1 - t0) as f64 / freq_f) * 1_000_000.0) * 0.5;
                samples_us.push(half_trip_us.max(0.1));
            }
        }

        let _ = worker.join();
        close_handle(ev_ping);
        close_handle(ev_pong);
        FreeLibrary(k32);

        if samples_us.is_empty() {
            return (0.0, 0.0);
        }
        samples_us.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let n = samples_us.len();
        (samples_us[n / 2], samples_us[(n * 99) / 100])
    }
}

#[cfg(not(windows))]
fn measure_thread_wakeup_us() -> (f64, f64) {
    (0.0, 0.0)
}

fn run_latency_benchmark(timer_res_ms: f64) -> LatencyBenchResult {
    let _guard = PriorityGuard::enter(false);
    let mut samples_us = Vec::with_capacity(180);
    let target = Duration::from_millis(1);

    for _ in 0..180 {
        let t0 = Instant::now();
        std::thread::sleep(target);
        let elapsed = t0.elapsed();
        let jitter_us = elapsed
            .checked_sub(target)
            .map(|d| d.as_secs_f64() * 1_000_000.0)
            .unwrap_or(0.0);
        samples_us.push(jitter_us);
    }

    samples_us.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = samples_us.len();
    let min_us = samples_us[0];
    let p50_us = samples_us[n / 2];
    let p95_us = samples_us[(n * 95) / 100];
    let p99_us = samples_us[(n * 99) / 100];
    let max_us = samples_us[n - 1];

    let (wakeup_p50_us, wakeup_p99_us) = measure_thread_wakeup_us();

    let rating = if wakeup_p99_us <= 0.0 {
        "Partial (Wakeup Probe Unavailable)"
    } else if wakeup_p99_us < 25.0 && p99_us < 400.0 {
        "Ultra Low Latency"
    } else if p99_us < 900.0 && wakeup_p99_us < 65.0 {
        "Good (Responsive)"
    } else {
        "High Jitter"
    };

    let jitter_score = 1800.0 / (1.0 + p99_us / 300.0);
    let wakeup_score = if wakeup_p99_us > 0.0 {
        1800.0 / (1.0 + wakeup_p99_us / 20.0)
    } else {
        0.0
    };
    let score = if wakeup_p99_us <= 0.0 {
        jitter_score.round() as u32
    } else {
        (jitter_score + wakeup_score).max(150.0).round() as u32
    };

    LatencyBenchResult {
        timer_res_ms,
        min_us,
        p50_us,
        p95_us,
        p99_us,
        max_us,
        wakeup_p50_us,
        wakeup_p99_us,
        rating,
        score,
    }
}

fn disk_bench_failed() -> DiskBenchResult {
    DiskBenchResult {
        rand_read_mbps: 0.0,
        rand_write_mbps: 0.0,
        avg_io_us: 0.0,
        score: 0,
    }
}

struct TempFileGuard(std::path::PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[repr(align(4096))]
struct Aligned4K([u8; 4096]);

#[repr(align(4096))]
struct Aligned64K([u8; 64 * 1024]);

fn open_unbuffered(
    path: &std::path::Path,
    create: bool,
    read: bool,
    write: bool,
    truncate: bool,
) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(create).read(read).write(write).truncate(truncate);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_NO_BUFFERING bypasses the OS Page Cache so I/O reflects actual storage.
        const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
        opts.custom_flags(FILE_FLAG_NO_BUFFERING);
    }
    opts.open(path)
}

fn run_disk_benchmark() -> DiskBenchResult {
    let temp_path = std::env::temp_dir().join(format!(
        "sudo_tweak_bench_4k_{}_{}.bin",
        std::process::id(),
        Local::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _cleanup = TempFileGuard(temp_path.clone());

    let file_size: usize = 16 * 1024 * 1024;
    let block_size: usize = 4096;
    let total_blocks = file_size / block_size;

    let init_buf = Aligned64K([0xA5_u8; 64 * 1024]);
    {
        let Ok(mut f) = open_unbuffered(&temp_path, true, false, true, true) else {
            return disk_bench_failed();
        };
        for _ in 0..(file_size / init_buf.0.len()) {
            if f.write_all(&init_buf.0).is_err() {
                return disk_bench_failed();
            }
        }
        if f.sync_all().is_err() {
            return disk_bench_failed();
        }
    }

    let read_ops = 512usize;
    let write_ops = 256usize;
    let mut rng: u64 = 0xD1B5_4A32_D192_ED03;

    let Ok(mut f) = open_unbuffered(&temp_path, false, true, true, false) else {
        return disk_bench_failed();
    };

    let mut r_buf = Aligned4K([0u8; 4096]);
    let t_r = Instant::now();
    for _ in 0..read_ops {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let blk = (rng as usize) % total_blocks;
        if f.seek(SeekFrom::Start((blk * block_size) as u64)).is_err() {
            return disk_bench_failed();
        }
        if f.read_exact(&mut r_buf.0).is_err() {
            return disk_bench_failed();
        }
        black_box(r_buf.0[0]);
    }
    let r_sec = t_r.elapsed().as_secs_f64().max(0.0001);
    let read_mbps = ((read_ops * block_size) as f64 / (1024.0 * 1024.0)) / r_sec;

    let w_buf = Aligned4K([0x5C_u8; 4096]);
    let t_w = Instant::now();
    for _ in 0..write_ops {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let blk = (rng as usize) % total_blocks;
        if f.seek(SeekFrom::Start((blk * block_size) as u64)).is_err() {
            return disk_bench_failed();
        }
        if f.write_all(&w_buf.0).is_err() {
            return disk_bench_failed();
        }
    }
    if f.sync_data().is_err() {
        return disk_bench_failed();
    }
    let w_sec = t_w.elapsed().as_secs_f64().max(0.0001);
    let write_mbps = ((write_ops * block_size) as f64 / (1024.0 * 1024.0)) / w_sec;

    let total_ops = (read_ops + write_ops) as f64;
    let avg_io_us = ((r_sec + w_sec) * 1_000_000.0) / total_ops;
    let score = ((read_mbps * 12.0) + (write_mbps * 16.0)).round() as u32;

    DiskBenchResult {
        rand_read_mbps: read_mbps,
        rand_write_mbps: write_mbps,
        avg_io_us,
        score,
    }
}

#[cfg(windows)]
static BENCH_ABORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(windows)]
unsafe extern "system" fn bench_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        if msg == WM_KEYDOWN && wparam == 0x1B_usize {
            BENCH_ABORTED.store(true, std::sync::atomic::Ordering::Relaxed);
            return 0;
        }
        if msg == WM_CLOSE {
            BENCH_ABORTED.store(true, std::sync::atomic::Ordering::Relaxed);
            return 0;
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }
}

#[cfg(windows)]
fn run_fullscreen_gpu_benchmark(duration_sec: f64) -> GpuBenchResult {
    unsafe {
        BENCH_ABORTED.store(false, std::sync::atomic::Ordering::Relaxed);
        let width = GetSystemMetrics(SM_CXSCREEN).max(800);
        let height = GetSystemMetrics(SM_CYSCREEN).max(600);
        let hinst: HMODULE = GetModuleHandleW(std::ptr::null());
        let cls_w: Vec<u16> = "SudoTweakFSBench\0".encode_utf16().collect();
        let title_w: Vec<u16> = "sudo tweak GPU Benchmark\0".encode_utf16().collect();

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_OWNDC | CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(bench_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: cls_w.as_ptr(),
            hIconSm: std::ptr::null_mut(),
        };

        if RegisterClassExW(&wc) == 0 {
            return gpu_error("Failed to register benchmark window class");
        }

        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            WS_POPUP | WS_VISIBLE,
            0,
            0,
            width,
            height,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            UnregisterClassW(cls_w.as_ptr(), hinst);
            return gpu_error("Failed to create fullscreen benchmark window");
        }

        SetForegroundWindow(hwnd);
        let hdc = GetDC(hwnd);

        let gl_dll = LoadLibraryA(c"opengl32.dll".as_ptr().cast::<u8>());
        let mut hglrc: *mut c_void = std::ptr::null_mut();
        let mut use_gl = false;

        let mut p_wgl_make: Option<unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32> = None;
        let mut p_wgl_del: Option<unsafe extern "system" fn(*mut c_void) -> i32> = None;
        let mut p_gl_vp: Option<unsafe extern "system" fn(i32, i32, i32, i32)> = None;
        let mut p_gl_clear_col: Option<unsafe extern "system" fn(f32, f32, f32, f32)> = None;
        let mut p_gl_clear: Option<unsafe extern "system" fn(u32)> = None;
        let mut p_gl_color: Option<unsafe extern "system" fn(f32, f32, f32)> = None;
        let mut p_gl_rect: Option<unsafe extern "system" fn(f32, f32, f32, f32)> = None;
        let mut p_gl_finish: Option<unsafe extern "system" fn()> = None;

        if !gl_dll.is_null() {
            let mut pfd: PIXELFORMATDESCRIPTOR = std::mem::zeroed();
            pfd.nSize = std::mem::size_of::<PIXELFORMATDESCRIPTOR>() as u16;
            pfd.nVersion = 1;
            pfd.dwFlags = 0x0004 | 0x0020 | 0x0001;
            pfd.cColorBits = 32;
            pfd.cDepthBits = 24;
            let pf = ChoosePixelFormat(hdc, &pfd);

            if pf != 0 && SetPixelFormat(hdc, pf, &pfd) != 0
                && let (
                    Some(c),
                    Some(m),
                    Some(d),
                    Some(vp),
                    Some(cc),
                    Some(cl),
                    Some(co),
                    Some(rc),
                    Some(fn_),
                ) = (
                    GetProcAddress(gl_dll, c"wglCreateContext".as_ptr().cast::<u8>()),
                    GetProcAddress(gl_dll, c"wglMakeCurrent".as_ptr().cast::<u8>()),
                    GetProcAddress(gl_dll, c"wglDeleteContext".as_ptr().cast::<u8>()),
                    GetProcAddress(gl_dll, c"glViewport".as_ptr().cast::<u8>()),
                    GetProcAddress(gl_dll, c"glClearColor".as_ptr().cast::<u8>()),
                    GetProcAddress(gl_dll, c"glClear".as_ptr().cast::<u8>()),
                    GetProcAddress(gl_dll, c"glColor3f".as_ptr().cast::<u8>()),
                    GetProcAddress(gl_dll, c"glRectf".as_ptr().cast::<u8>()),
                    GetProcAddress(gl_dll, c"glFinish".as_ptr().cast::<u8>()),
                ) {
                    let wgl_create: unsafe extern "system" fn(*mut c_void) -> *mut c_void =
                        transmute(c);
                    let wgl_make: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
                        transmute(m);
                    hglrc = wgl_create(hdc);
                    if !hglrc.is_null() && wgl_make(hdc, hglrc) != 0 {
                        if let Some(gp) =
                            GetProcAddress(gl_dll, c"wglGetProcAddress".as_ptr().cast::<u8>())
                        {
                            let wgl_get_proc: unsafe extern "system" fn(*const u8) -> *const c_void =
                                transmute(gp);
                            let ext_ptr = wgl_get_proc(c"wglSwapIntervalEXT".as_ptr().cast::<u8>());
                            let ext_addr = ext_ptr as usize;
                            if ext_addr > 3 && (ext_ptr as isize) != -1 {
                                let wgl_swap_interval: unsafe extern "system" fn(i32) -> i32 =
                                    transmute(ext_ptr);
                                let _ = wgl_swap_interval(0);
                            }
                        }
                        p_wgl_make = Some(wgl_make);
                        p_wgl_del = Some(transmute(d));
                        p_gl_vp = Some(transmute(vp));
                        p_gl_clear_col = Some(transmute(cc));
                        p_gl_clear = Some(transmute(cl));
                        p_gl_color = Some(transmute(co));
                        p_gl_rect = Some(transmute(rc));
                        p_gl_finish = Some(transmute(fn_));
                        use_gl = true;
                    }
                }
        }

        let mem_dc = if !use_gl { CreateCompatibleDC(hdc) } else { std::ptr::null_mut() };
        let bmp = if !use_gl {
            CreateCompatibleBitmap(hdc, width, height)
        } else {
            std::ptr::null_mut()
        };
        let old_bmp = if !use_gl { SelectObject(mem_dc, bmp) } else { std::ptr::null_mut() };
        let bg_brush = if !use_gl { CreateSolidBrush(0x0018120F) } else { std::ptr::null_mut() };
        let accent_brush = if !use_gl { CreateSolidBrush(0x00F6823B) } else { std::ptr::null_mut() };
        let alt_brush = if !use_gl { CreateSolidBrush(0x005E55A8) } else { std::ptr::null_mut() };

        let mut msg: MSG = std::mem::zeroed();
        let mut frame_times_ms = Vec::with_capacity(4096);
        let mut phase: f64 = 0.0;
        let t_start = Instant::now();
        let warmup = Duration::from_millis(500);
        let total_dur = Duration::from_secs_f64(duration_sec) + warmup;
        let mut last_t = Instant::now();
        let cx = width / 2;
        let cy = height / 2;
        let full_rc = windows_sys::Win32::Foundation::RECT {
            left: 0,
            top: 0,
            right: width,
            bottom: height,
        };

        if use_gl
            && let (Some(vp), Some(cc)) = (p_gl_vp, p_gl_clear_col)
        {
            vp(0, 0, width, height);
            cc(0.06, 0.07, 0.10, 1.0);
        }

        while !BENCH_ABORTED.load(std::sync::atomic::Ordering::Relaxed) && t_start.elapsed() < total_dur {
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            if use_gl {
                if let (Some(cl), Some(co), Some(rc), Some(fn_)) =
                    (p_gl_clear, p_gl_color, p_gl_rect, p_gl_finish)
                {
                    cl(0x0000_4000);
                    for i in 0..36 {
                        let ang = phase + (i as f64) * 0.1745;
                        let rad = 0.15 + ((i % 6) as f64) * 0.11;
                        let fx = (ang.cos() * rad) as f32;
                        let fy = (ang.sin() * rad) as f32;
                        if i % 2 == 0 {
                            co(0.23, 0.51, 0.96);
                        } else {
                            co(0.39, 0.40, 0.95);
                        }
                        rc(fx - 0.045, fy - 0.065, fx + 0.045, fy + 0.065);
                    }
                    fn_();
                    let _ = SwapBuffers(hdc);
                }
            } else {
                FillRect(mem_dc, &full_rc, bg_brush);
                for i in 0..24 {
                    let ang = phase + (i as f64) * 0.261;
                    let rad = (width.min(height) as f64) * (0.12 + ((i % 5) as f64) * 0.055);
                    let bx = cx + (ang.cos() * rad) as i32;
                    let by = cy + (ang.sin() * rad) as i32;
                    let box_rc = windows_sys::Win32::Foundation::RECT {
                        left: bx - 28,
                        top: by - 28,
                        right: bx + 28,
                        bottom: by + 28,
                    };
                    let brush = if i % 2 == 0 { accent_brush } else { alt_brush };
                    FillRect(mem_dc, &box_rc, brush);
                }
                BitBlt(hdc, 0, 0, width, height, mem_dc, 0, 0, SRCCOPY);
                let _ = SwapBuffers(hdc);
            }

            let now = Instant::now();
            if t_start.elapsed() > warmup {
                let dt_ms = (now - last_t).as_secs_f64() * 1000.0;
                frame_times_ms.push(dt_ms.max(0.05));
            }
            last_t = now;
            phase = (phase + 0.075) % std::f64::consts::TAU;
        }

        if use_gl {
            if let (Some(m), Some(d)) = (p_wgl_make, p_wgl_del) {
                m(std::ptr::null_mut(), std::ptr::null_mut());
                d(hglrc);
            }
        } else {
            SelectObject(mem_dc, old_bmp);
            DeleteObject(bmp);
            DeleteObject(bg_brush);
            DeleteObject(accent_brush);
            DeleteObject(alt_brush);
            DeleteDC(mem_dc);
        }
        if !gl_dll.is_null() {
            FreeLibrary(gl_dll);
        }
        ReleaseDC(hwnd, hdc);
        DestroyWindow(hwnd);
        UnregisterClassW(cls_w.as_ptr(), hinst);

        if frame_times_ms.is_empty() {
            return gpu_error("Benchmark aborted before collecting frames");
        }

        let total_ms: f64 = frame_times_ms.iter().sum();
        let frames = frame_times_ms.len();
        let avg_fps = (frames as f64 * 1000.0) / total_ms;
        let avg_ft = total_ms / (frames as f64);

        frame_times_ms.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
        let one_pct = (frames / 100).max(1);
        let zero_one_pct = (frames / 1000).max(1);
        let slowest_1pct: f64 = frame_times_ms[..one_pct].iter().sum::<f64>() / (one_pct as f64);
        let slowest_01pct: f64 =
            frame_times_ms[..zero_one_pct].iter().sum::<f64>() / (zero_one_pct as f64);
        let one_percent_low = 1000.0 / slowest_1pct;
        let zero_one_percent_low = 1000.0 / slowest_01pct;
        let p99_ft = frame_times_ms[one_pct - 1];

        let pixel_factor = ((width as f64) * (height as f64)) / (1920.0 * 1080.0);
        let score = if use_gl {
            ((avg_fps * 8.0 + one_percent_low * 6.0 + zero_one_percent_low * 4.0)
                * pixel_factor.max(0.65)) as u32
        } else {
            0
        };

        GpuBenchResult {
            backend: if use_gl {
                "OpenGL Hardware Frame-Pacer".to_string()
            } else {
                "Win32 GDI Software Fallback (Not GPU Score)".to_string()
            },
            frames,
            avg_fps,
            one_percent_low,
            zero_one_percent_low,
            avg_frametime_ms: avg_ft,
            p99_frametime_ms: p99_ft,
            score,
            error: if use_gl {
                None
            } else {
                Some("OpenGL unavailable; GDI software fallback excluded from GPU score".to_string())
            },
        }
    }
}

#[cfg(not(windows))]
fn run_fullscreen_gpu_benchmark(_duration_sec: f64) -> GpuBenchResult {
    gpu_error("Windows only")
}

fn gpu_error(msg: &str) -> GpuBenchResult {
    GpuBenchResult {
        backend: "N/A".to_string(),
        frames: 0,
        avg_fps: 0.0,
        one_percent_low: 0.0,
        zero_one_percent_low: 0.0,
        avg_frametime_ms: 0.0,
        p99_frametime_ms: 0.0,
        score: 0,
        error: Some(msg.to_string()),
    }
}