use std::path::{Component, PathBuf, Prefix};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::{AppConfig, StrategyProfile};
use crate::diagnostics::{
    emergency_reset_network_driver, repair_stopped_windivert_service, reset_hosts_to_default,
    save_hosts_backup_to_desktop, stop_conflicting_dpi_tools, stop_conflicting_vpn_tools,
    write_default_hosts_only, HostsResetResult, HostsStatus,
};
use crate::driver::{
    check_driver_status, download_and_install_driver, harden_existing_driver_dir, DriverStatus,
};
#[cfg(windows)]
use crate::ecosystem::{to_wide, CREATE_NO_WINDOW};
use crate::ecosystem::{
    get_app_data_dir, is_english, is_process_elevated, is_reparse_point, loc,
    set_app_data_dir_override, set_current_language, set_service_mode,
};
use crate::engine::{EngineManager, EngineSnapshot, LogEntry, RecentDomainEntry};
use crate::updater::CURRENT_APP_VERSION;

pub const SERVICE_NAME: &str = "FoidyOpenWayService";
pub const SERVICE_DISPLAY_NAME: &str = "Foidy OpenWay Network Service";
pub const SERVICE_DESCRIPTION: &str = "Manages the WinDivert network driver and packet optimization engine for Foidy OpenWay.";
pub const PIPE_NAME: &str = r"\\.\pipe\FoidyOpenWayService_v1";

const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatusInfo {
    pub installed: bool,
    pub running: bool,
    pub connected: bool,
    pub service_version: Option<String>,
    pub fallback_elevated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServiceEnvelope {
    app_data_dir: String,
    language: String,
    request: ServiceRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "payload")]
enum ServiceRequest {
    Ping,
    IsRunning,
    Snapshot,
    StartEngine {
        config: Box<AppConfig>,
        override_strategy: Option<StrategyProfile>,
    },
    StopEngine,
    HotReloadConfig {
        config: Box<AppConfig>,
    },
    HotSwapStrategy {
        config: Box<AppConfig>,
        strategy: StrategyProfile,
    },
    ObservedTypicalHops,
    GetFilterSummary,
    GetLogs,
    ClearLogs,
    GetRecentDomains,
    ClearRecentDomains,
    PushLog {
        level: String,
        message: String,
    },
    InstallDriver,
    EmergencyResetDriver,
    ResetHostsOnly,
    WriteHostsContent {
        content: String,
    },
    StopConflictingDpiTools,
    StopConflictingVpnTools {
        user_proxy_active: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data")]
enum ServiceResponse {
    Ok,
    Err(String),
    Pong { version: String, pid: u32 },
    Bool(bool),
    OptionU8(Option<u8>),
    Text(String),
    StringList(Vec<String>),
    Snapshot(EngineSnapshot),
    Logs(Vec<LogEntry>),
    RecentDomains(Vec<RecentDomainEntry>),
    Driver(DriverStatus),
    Hosts(HostsStatus),
}

pub fn validate_client_app_data_dir(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return None;
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return None;
    }
    #[cfg(windows)]
    {
        match path.components().next()? {
            Component::Prefix(p) if matches!(p.kind(), Prefix::Disk(_)) => {}
            _ => return None,
        }
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return None;
        }
    }
    let leaf = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    let parent = path
        .parent()?
        .file_name()?
        .to_string_lossy()
        .to_ascii_lowercase();
    if leaf != "foidyopenway" || parent != "foidytechnologies" {
        return None;
    }
    if is_reparse_point(&path) || path.parent().is_some_and(is_reparse_point) {
        return None;
    }
    Some(path)
}

#[cfg(windows)]
fn write_all_handle(handle: windows::Win32::Foundation::HANDLE, mut data: &[u8]) -> Result<(), String> {
    use windows::Win32::Storage::FileSystem::WriteFile;
    while !data.is_empty() {
        let mut written: u32 = 0;
        unsafe {
            WriteFile(handle, Some(data), Some(&mut written), None)
                .map_err(|e| format!("pipe write failed: {e}"))?;
        }
        if written == 0 {
            return Err("pipe write returned 0 bytes".to_string());
        }
        data = &data[written as usize..];
    }
    Ok(())
}

#[cfg(windows)]
fn read_exact_handle(handle: windows::Win32::Foundation::HANDLE, mut buf: &mut [u8]) -> Result<(), String> {
    use windows::Win32::Storage::FileSystem::ReadFile;
    while !buf.is_empty() {
        let mut read: u32 = 0;
        unsafe {
            ReadFile(handle, Some(buf), Some(&mut read), None)
                .map_err(|e| format!("pipe read failed: {e}"))?;
        }
        if read == 0 {
            return Err("pipe EOF".to_string());
        }
        buf = &mut buf[read as usize..];
    }
    Ok(())
}

#[cfg(windows)]
fn write_framed_json<T: Serialize>(
    handle: windows::Win32::Foundation::HANDLE,
    val: &T,
) -> Result<(), String> {
    use windows::Win32::Storage::FileSystem::FlushFileBuffers;
    let payload = serde_json::to_vec(val).map_err(|e| format!("json encode: {e}"))?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err("IPC payload exceeds maximum size".to_string());
    }
    let len_bytes = (payload.len() as u32).to_le_bytes();
    write_all_handle(handle, &len_bytes)?;
    write_all_handle(handle, &payload)?;
    let _ = unsafe { FlushFileBuffers(handle) };
    Ok(())
}

#[cfg(windows)]
fn read_framed_json<T: for<'de> Deserialize<'de>>(
    handle: windows::Win32::Foundation::HANDLE,
) -> Result<T, String> {
    let mut len_bytes = [0u8; 4];
    read_exact_handle(handle, &mut len_bytes)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(format!("invalid IPC frame length: {len}"));
    }
    let mut buf = Vec::with_capacity(len.min(65_536));
    let mut remaining = len;
    let mut chunk = [0u8; 16_384];
    while remaining > 0 {
        let to_read = remaining.min(chunk.len());
        read_exact_handle(handle, &mut chunk[..to_read])?;
        buf.extend_from_slice(&chunk[..to_read]);
        remaining -= to_read;
    }
    serde_json::from_slice(&buf).map_err(|e| format!("json decode: {e}"))
}

#[cfg(windows)]
fn call_service_raw(req: ServiceRequest) -> Result<ServiceResponse, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_NONE, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };
    use windows::Win32::System::Pipes::WaitNamedPipeW;

    let pipe_w = to_wide(PIPE_NAME);
    let mut handle = None;

    for attempt in 0..8 {
        let res = unsafe {
            CreateFileW(
                PCWSTR(pipe_w.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                None,
            )
        };
        match res {
            Ok(h) => {
                handle = Some(h);
                break;
            }
            Err(e) => {
                let last = unsafe { GetLastError() };
                if last == ERROR_PIPE_BUSY && attempt < 7 {
                    let _ = unsafe { WaitNamedPipeW(PCWSTR(pipe_w.as_ptr()), 1500) };
                    continue;
                }
                return Err(format!("Service pipe unavailable: {e}"));
            }
        }
    }

    let handle = handle.ok_or_else(|| "Service pipe busy timeout".to_string())?;
    let envelope = ServiceEnvelope {
        app_data_dir: get_app_data_dir().to_string_lossy().to_string(),
        language: if is_english() {
            "en".to_string()
        } else {
            "ru".to_string()
        },
        request: req,
    };

    let result = (|| {
        write_framed_json(handle, &envelope)?;
        read_framed_json::<ServiceResponse>(handle)
    })();

    unsafe {
        let _ = CloseHandle(handle);
    }
    result
}

#[cfg(not(windows))]
fn call_service_raw(_req: ServiceRequest) -> Result<ServiceResponse, String> {
    Err("Windows Service is only supported on Windows".to_string())
}

#[cfg(windows)]
pub fn query_service_state() -> (bool, bool) {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };

    let name_w = to_wide(SERVICE_NAME);
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return (false, false);
        };
        let res = match OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_STATUS) {
            Ok(svc) => {
                let mut status = SERVICE_STATUS::default();
                let running = QueryServiceStatus(svc, &mut status).is_ok()
                    && status.dwCurrentState == SERVICE_RUNNING;
                let _ = CloseServiceHandle(svc);
                (true, running)
            }
            Err(_) => (false, false),
        };
        let _ = CloseServiceHandle(scm);
        res
    }
}

#[cfg(not(windows))]
pub fn query_service_state() -> (bool, bool) {
    (false, false)
}

#[cfg(windows)]
pub fn try_start_service_unprivileged() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW,
        SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS,
    };

    let name_w = to_wide(SERVICE_NAME);
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return false;
        };
        let Ok(svc) = OpenServiceW(
            scm,
            PCWSTR(name_w.as_ptr()),
            SERVICE_QUERY_STATUS | SERVICE_START,
        ) else {
            let _ = CloseServiceHandle(scm);
            return false;
        };

        let mut status = SERVICE_STATUS::default();
        if QueryServiceStatus(svc, &mut status).is_ok() && status.dwCurrentState == SERVICE_RUNNING {
            let _ = CloseServiceHandle(svc);
            let _ = CloseServiceHandle(scm);
            return true;
        }

        let _ = StartServiceW(svc, None);
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut started = false;
        while Instant::now() < deadline {
            if QueryServiceStatus(svc, &mut status).is_ok()
                && status.dwCurrentState == SERVICE_RUNNING
            {
                started = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }

        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        started
    }
}

#[cfg(not(windows))]
pub fn try_start_service_unprivileged() -> bool {
    false
}

#[cfg(windows)]
pub fn install_and_start_service() -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    use windows::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, CreateServiceW,
        OpenSCManagerW, OpenServiceW, QueryServiceStatus, SetServiceObjectSecurity, StartServiceW,
        SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
        SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_RUNNING,
        SERVICE_STATUS, SERVICE_WIN32_OWN_PROCESS,
    };

    if !is_process_elevated() {
        return Err(loc(
            "Для установки службы требуются права Администратора",
            "Administrator privileges are required to install the service",
        )
        .to_string());
    }

    let exe_path = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let bin_cmd = format!("\"{}\" --service", exe_path.display());

    let name_w = to_wide(SERVICE_NAME);
    let display_w = to_wide(SERVICE_DISPLAY_NAME);
    let bin_w = to_wide(&bin_cmd);
    let mut desc_w = to_wide(SERVICE_DESCRIPTION);

    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
            .map_err(|e| format!("OpenSCManagerW failed: {e}"))?;

        let svc = match OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) {
            Ok(existing) => {
                ChangeServiceConfigW(
                    existing,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(bin_w.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR(display_w.as_ptr()),
                )
                .map_err(|e| format!("ChangeServiceConfigW failed: {e}"))?;
                existing
            }
            Err(_) => CreateServiceW(
                scm,
                PCWSTR(name_w.as_ptr()),
                PCWSTR(display_w.as_ptr()),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                PCWSTR(bin_w.as_ptr()),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
            .map_err(|e| format!("CreateServiceW failed: {e}"))?,
        };

        let desc = SERVICE_DESCRIPTIONW {
            lpDescription: windows::core::PWSTR(desc_w.as_mut_ptr()),
        };
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_DESCRIPTION,
            Some(&desc as *const _ as *const std::ffi::c_void),
        );

        // Secure service DACL:
        // - SYSTEM (SY) & Administrators (BA): full control
        // - Interactive Users (IU): query status (LC) + start service (RP) only
        //   (cannot modify binary path, delete service, or alter security)
        let sddl = to_wide("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;LCRP;;;IU)");
        let mut sd = PSECURITY_DESCRIPTOR::default();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .is_ok()
        {
            let _ = SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd);
            let _ = LocalFree(HLOCAL(sd.0));
        }

        let _ = Command::new("sc")
            .args([
                "failure",
                SERVICE_NAME,
                "reset=",
                "86400",
                "actions=",
                "restart/3000/restart/5000/\"\"/0",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        let mut status = SERVICE_STATUS::default();
        let already_running = QueryServiceStatus(svc, &mut status).is_ok()
            && status.dwCurrentState == SERVICE_RUNNING;

        if !already_running {
            let _ = StartServiceW(svc, None);
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if QueryServiceStatus(svc, &mut status).is_ok()
                    && status.dwCurrentState == SERVICE_RUNNING
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }

        let is_running = QueryServiceStatus(svc, &mut status).is_ok()
            && status.dwCurrentState == SERVICE_RUNNING;

        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);

        if !is_running {
            return Err(loc(
                "Служба установлена, но не успела запуститься. Попробуйте ещё раз.",
                "Service was installed but did not start in time. Please try again.",
            )
            .to_string());
        }
    }

    harden_existing_driver_dir();
    Ok(())
}

#[cfg(not(windows))]
pub fn install_and_start_service() -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
pub fn uninstall_service() -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
        QueryServiceStatus, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_CONTROL_STOP,
        SERVICE_STATUS, SERVICE_STOPPED,
    };

    let name_w = to_wide(SERVICE_NAME);
    unsafe {
        if let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) {
            if let Ok(svc) = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) {
                let mut status = SERVICE_STATUS::default();
                let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
                let deadline = Instant::now() + Duration::from_secs(8);
                while Instant::now() < deadline {
                    if QueryServiceStatus(svc, &mut status).is_ok()
                        && status.dwCurrentState == SERVICE_STOPPED
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
                let _ = DeleteService(svc);
                let _ = CloseServiceHandle(svc);
            }
            let _ = CloseServiceHandle(scm);
        }
    }
    repair_stopped_windivert_service(true);
    Ok(())
}

#[cfg(not(windows))]
pub fn uninstall_service() -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
pub fn trigger_elevated_service_install() -> Result<bool, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    if is_process_elevated() {
        install_and_start_service()?;
        return Ok(true);
    }

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let verb_w = to_wide("runas");
    let file_w = to_wide(&exe.to_string_lossy());
    let params_w = to_wide("--install-service");

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    let launched = unsafe { ShellExecuteExW(&mut sei) };
    if launched.is_err() {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Ok(false);
        }
        return Err(if is_english() {
            format!("Failed to request Administrator rights to install service (code {})", err.0)
        } else {
            format!(
                "Не удалось запросить права Администратора для установки службы (код {})",
                err.0
            )
        });
    }

    let mut exit_code: u32 = 1;
    if !sei.hProcess.is_invalid() {
        unsafe {
            let _ = WaitForSingleObject(sei.hProcess, 25_000);
            let _ = GetExitCodeProcess(sei.hProcess, &mut exit_code);
            let _ = CloseHandle(sei.hProcess);
        }
    }

    if exit_code == 0 {
        for _ in 0..15 {
            if matches!(call_service_raw(ServiceRequest::Ping), Ok(ServiceResponse::Pong { .. })) {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        Ok(query_service_state().1)
    } else {
        Err(loc(
            "Не удалось установить или запустить службу Foidy OpenWay.",
            "Failed to install or start the Foidy OpenWay service.",
        )
        .to_string())
    }
}

#[cfg(not(windows))]
pub fn trigger_elevated_service_install() -> Result<bool, String> {
    Ok(false)
}

#[cfg(windows)]
mod win_svc_host {
    use super::*;
    use std::sync::atomic::{AtomicU32, AtomicUsize};
    use std::sync::OnceLock;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HLOCAL, INVALID_HANDLE_VALUE,
        NO_ERROR,
    };
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_NONE, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
        PIPE_WAIT,
    };
    use windows::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
        SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE,
    };

    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    static STATUS_HANDLE_RAW: AtomicUsize = AtomicUsize::new(0);
    static OWNER_UI_PID: AtomicU32 = AtomicU32::new(0);
    static SERVICE_ENGINE: OnceLock<Arc<EngineManager>> = OnceLock::new();

    /// Watches the owning UI process so that if the user terminates it via
    /// Taskbar "End task" / Task Manager (`TerminateProcess`), the service
    /// immediately stops WinDivert bypass instead of leaving it active invisibly.
    fn watch_owner_ui_process(client_pid: u32, engine: Arc<EngineManager>) {
        if client_pid == 0 {
            return;
        }
        if OWNER_UI_PID.swap(client_pid, Ordering::SeqCst) == client_pid {
            return;
        }
        let Ok(proc_handle) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, client_pid) })
        else {
            let _ =
                OWNER_UI_PID.compare_exchange(client_pid, 0, Ordering::SeqCst, Ordering::SeqCst);
            return;
        };
        let raw_proc = proc_handle.0 as usize;
        std::thread::spawn(move || {
            let h = windows::Win32::Foundation::HANDLE(raw_proc as *mut std::ffi::c_void);
            unsafe {
                let _ = WaitForSingleObject(h, INFINITE);
                let _ = CloseHandle(h);
            }
            if OWNER_UI_PID
                .compare_exchange(client_pid, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
                && engine.is_running()
            {
                engine.push_log(
                    "info",
                    loc(
                        "Приложение было принудительно закрыто – обход остановлен",
                        "Application process terminated – bypass stopped",
                    ),
                );
                let _ = engine.stop();
            }
        });
    }

    fn report_status(state: SERVICE_STATUS_CURRENT_STATE, exit_code: u32, wait_hint: u32) {
        let raw = STATUS_HANDLE_RAW.load(Ordering::SeqCst);
        if raw == 0 {
            return;
        }
        let handle = SERVICE_STATUS_HANDLE(raw as *mut std::ffi::c_void);
        let controls = if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        unsafe {
            let _ = SetServiceStatus(handle, &status);
        }
    }

    fn wake_pipe_listener() {
        let pipe_w = to_wide(PIPE_NAME);
        unsafe {
            if let Ok(h) = CreateFileW(
                PCWSTR(pipe_w.as_ptr()),
                0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                None,
            ) {
                let _ = CloseHandle(h);
            }
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut std::ffi::c_void,
        _context: *mut std::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                STOP_REQUESTED.store(true, Ordering::SeqCst);
                report_status(SERVICE_STOP_PENDING, 0, 5000);
                wake_pipe_listener();
                NO_ERROR.0
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
            _ => NO_ERROR.0,
        }
    }

    fn dispatch_request(
        engine: &Arc<EngineManager>,
        env: ServiceEnvelope,
        client_pid: u32,
    ) -> ServiceResponse {
        set_current_language(&env.language);
        if let Some(valid_dir) = validate_client_app_data_dir(&env.app_data_dir) {
            set_app_data_dir_override(valid_dir);
        }

        match env.request {
            ServiceRequest::Ping => ServiceResponse::Pong {
                version: CURRENT_APP_VERSION.to_string(),
                pid: std::process::id(),
            },
            ServiceRequest::IsRunning => ServiceResponse::Bool(engine.is_running()),
            ServiceRequest::Snapshot => ServiceResponse::Snapshot(engine.snapshot()),
            ServiceRequest::StartEngine {
                config,
                override_strategy,
            } => {
                watch_owner_ui_process(client_pid, Arc::clone(engine));
                match engine.start(&config, override_strategy) {
                    Ok(snap) => ServiceResponse::Snapshot(snap),
                    Err(e) => ServiceResponse::Err(e),
                }
            }
            ServiceRequest::StopEngine => ServiceResponse::Snapshot(engine.stop()),
            ServiceRequest::HotReloadConfig { config } => {
                watch_owner_ui_process(client_pid, Arc::clone(engine));
                engine.hot_reload_config(&config);
                ServiceResponse::Ok
            }
            ServiceRequest::HotSwapStrategy { config, strategy } => {
                watch_owner_ui_process(client_pid, Arc::clone(engine));
                match engine.hot_swap_strategy(&config, strategy) {
                    Ok(()) => ServiceResponse::Ok,
                    Err(e) => ServiceResponse::Err(e),
                }
            }
            ServiceRequest::ObservedTypicalHops => {
                ServiceResponse::OptionU8(engine.observed_typical_hops())
            }
            ServiceRequest::GetFilterSummary => {
                ServiceResponse::Text(engine.get_filter_summary())
            }
            ServiceRequest::GetLogs => ServiceResponse::Logs(engine.get_logs()),
            ServiceRequest::ClearLogs => {
                engine.clear_logs();
                ServiceResponse::Ok
            }
            ServiceRequest::GetRecentDomains => {
                ServiceResponse::RecentDomains(engine.get_recent_domains())
            }
            ServiceRequest::ClearRecentDomains => {
                engine.clear_recent_domains();
                ServiceResponse::Ok
            }
            ServiceRequest::PushLog { level, message } => {
                engine.push_log(&level, message);
                ServiceResponse::Ok
            }
            ServiceRequest::InstallDriver => {
                match tauri::async_runtime::block_on(download_and_install_driver()) {
                    Ok(status) => ServiceResponse::Driver(status),
                    Err(e) => ServiceResponse::Err(e),
                }
            }
            ServiceRequest::EmergencyResetDriver => {
                let _ = engine.stop();
                match emergency_reset_network_driver() {
                    Ok(msg) => {
                        engine.push_log("warn", &msg);
                        ServiceResponse::Text(msg)
                    }
                    Err(e) => ServiceResponse::Err(e),
                }
            }
            ServiceRequest::ResetHostsOnly => match write_default_hosts_only() {
                Ok(status) => ServiceResponse::Hosts(status),
                Err(e) => ServiceResponse::Err(e),
            },
            ServiceRequest::WriteHostsContent { content } => {
                match crate::hosts::write_hosts_content_direct(&content) {
                    Ok(status) => ServiceResponse::Hosts(status),
                    Err(e) => ServiceResponse::Err(e),
                }
            }
            ServiceRequest::StopConflictingDpiTools => match stop_conflicting_dpi_tools() {
                Ok(stopped) => ServiceResponse::StringList(stopped),
                Err(e) => ServiceResponse::Err(e),
            },
            ServiceRequest::StopConflictingVpnTools { user_proxy_active } => {
                match stop_conflicting_vpn_tools(user_proxy_active) {
                    Ok(stopped) => ServiceResponse::StringList(stopped),
                    Err(e) => ServiceResponse::Err(e),
                }
            }
        }
    }

    fn create_secure_pipe_instance(
        pipe_w: &[u16],
        first_instance: bool,
    ) -> Result<windows::Win32::Foundation::HANDLE, String> {
        let sddl_w = to_wide("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)");
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .map_err(|e| format!("SDDL parse failed: {e}"))?;

            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: false.into(),
            };

            let open_mode = if first_instance {
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                PIPE_ACCESS_DUPLEX
            };

            let handle = CreateNamedPipeW(
                PCWSTR(pipe_w.as_ptr()),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                5000,
                Some(&sa),
            );
            let _ = LocalFree(HLOCAL(sd.0));

            if handle == INVALID_HANDLE_VALUE {
                Err(format!("CreateNamedPipeW failed: {:?}", GetLastError()))
            } else {
                Ok(handle)
            }
        }
    }

    fn run_pipe_server_loop(engine: Arc<EngineManager>) {
        const MAX_CONCURRENT_PIPE_WORKERS: usize = 32;
        static ACTIVE_PIPE_WORKERS: AtomicUsize = AtomicUsize::new(0);

        let pipe_w = to_wide(PIPE_NAME);
        let mut first_instance = true;
        while !STOP_REQUESTED.load(Ordering::SeqCst) {
            let handle = match create_secure_pipe_instance(&pipe_w, first_instance) {
                Ok(h) => {
                    first_instance = false;
                    h
                }
                Err(_) => {
                    first_instance = false;
                    std::thread::sleep(Duration::from_millis(250));
                    continue;
                }
            };

            let connected = unsafe {
                match ConnectNamedPipe(handle, None) {
                    Ok(()) => true,
                    Err(_) => GetLastError() == ERROR_PIPE_CONNECTED,
                }
            };

            if STOP_REQUESTED.load(Ordering::SeqCst) || !connected {
                unsafe {
                    let _ = DisconnectNamedPipe(handle);
                    let _ = CloseHandle(handle);
                }
                if STOP_REQUESTED.load(Ordering::SeqCst) {
                    break;
                }
                continue;
            }

            if ACTIVE_PIPE_WORKERS.load(Ordering::Acquire) >= MAX_CONCURRENT_PIPE_WORKERS {
                unsafe {
                    let _ = DisconnectNamedPipe(handle);
                    let _ = CloseHandle(handle);
                }
                continue;
            }
            ACTIVE_PIPE_WORKERS.fetch_add(1, Ordering::AcqRel);

            let eng = Arc::clone(&engine);
            let raw_handle = handle.0 as usize;
            std::thread::spawn(move || {
                struct WorkerDrop;
                impl Drop for WorkerDrop {
                    fn drop(&mut self) {
                        ACTIVE_PIPE_WORKERS.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = WorkerDrop;
                let h = windows::Win32::Foundation::HANDLE(raw_handle as *mut std::ffi::c_void);
                let mut client_pid: u32 = 0;
                let _ = unsafe { GetNamedPipeClientProcessId(h, &mut client_pid) };
                if let Ok(env) = read_framed_json::<ServiceEnvelope>(h) {
                    let resp = dispatch_request(&eng, env, client_pid);
                    let _ = write_framed_json(h, &resp);
                }
                unsafe {
                    let _ = DisconnectNamedPipe(h);
                    let _ = CloseHandle(h);
                }
            });
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        set_service_mode(true);
        harden_existing_driver_dir();
        let name_w = to_wide(SERVICE_NAME);
        let Ok(handle) = RegisterServiceCtrlHandlerExW(
            PCWSTR(name_w.as_ptr()),
            Some(service_ctrl_handler),
            None,
        ) else {
            return;
        };
        STATUS_HANDLE_RAW.store(handle.0 as usize, Ordering::SeqCst);
        report_status(SERVICE_START_PENDING, 0, 3000);

        let engine = SERVICE_ENGINE
            .get_or_init(|| Arc::new(EngineManager::new()))
            .clone();

        report_status(SERVICE_RUNNING, 0, 0);

        run_pipe_server_loop(Arc::clone(&engine));

        let _ = engine.stop();
        report_status(SERVICE_STOPPED, 0, 0);
    }

    pub fn run_windows_service() -> Result<(), String> {
        let mut name_w = to_wide(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(name_w.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR::null(),
                lpServiceProc: None,
            },
        ];

        unsafe {
            StartServiceCtrlDispatcherW(table.as_ptr())
                .map_err(|e| format!("StartServiceCtrlDispatcherW failed: {e}"))
        }
    }
}

#[cfg(windows)]
pub use win_svc_host::run_windows_service;

#[cfg(not(windows))]
pub fn run_windows_service() -> Result<(), String> {
    Err("Windows Service is only supported on Windows".to_string())
}

pub struct EngineBridge {
    local: Arc<EngineManager>,
    service_connected: AtomicBool,
}

impl EngineBridge {
    pub fn new() -> Self {
        let bridge = Self {
            local: Arc::new(EngineManager::new()),
            service_connected: AtomicBool::new(false),
        };
        bridge.refresh_connection();
        bridge
    }

    pub fn refresh_connection(&self) -> bool {
        let ok = matches!(
            call_service_raw(ServiceRequest::Ping),
            Ok(ServiceResponse::Pong { .. })
        );
        self.service_connected.store(ok, Ordering::SeqCst);
        ok
    }

    fn should_use_service(&self) -> bool {
        if self.service_connected.load(Ordering::Relaxed) {
            return true;
        }
        self.refresh_connection()
    }

    pub fn service_status(&self) -> ServiceStatusInfo {
        let (installed, running) = query_service_state();
        let service_version = match call_service_raw(ServiceRequest::Ping) {
            Ok(ServiceResponse::Pong { version, .. }) => {
                self.service_connected.store(true, Ordering::SeqCst);
                Some(version)
            }
            _ => {
                self.service_connected.store(false, Ordering::SeqCst);
                None
            }
        };
        let connected = service_version.is_some();
        ServiceStatusInfo {
            installed,
            running: running || connected,
            connected,
            service_version,
            fallback_elevated: !connected && is_process_elevated(),
        }
    }

    pub fn ensure_service_connected(&self, allow_uac_install: bool) -> Result<ServiceStatusInfo, String> {
        let mut status = self.service_status();
        if status.connected {
            return Ok(status);
        }

        if status.installed && try_start_service_unprivileged() {
            for _ in 0..10 {
                status = self.service_status();
                if status.connected {
                    return Ok(status);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }

        if allow_uac_install {
            let installed_now = trigger_elevated_service_install()?;
            if installed_now {
                status = self.service_status();
            }
        }

        Ok(status)
    }

    pub fn is_running(&self) -> bool {
        if self.should_use_service() {
            if let Ok(ServiceResponse::Bool(running)) = call_service_raw(ServiceRequest::IsRunning) {
                return running;
            }
            self.service_connected.store(false, Ordering::SeqCst);
        }
        self.local.is_running()
    }

    pub fn snapshot(&self) -> EngineSnapshot {
        if self.should_use_service() {
            if let Ok(ServiceResponse::Snapshot(snap)) = call_service_raw(ServiceRequest::Snapshot) {
                return snap;
            }
            self.service_connected.store(false, Ordering::SeqCst);
        }
        self.local.snapshot()
    }

    pub fn start(
        &self,
        cfg: &AppConfig,
        override_strategy: Option<StrategyProfile>,
    ) -> Result<EngineSnapshot, String> {
        if self.should_use_service() {
            match call_service_raw(ServiceRequest::StartEngine {
                config: Box::new(cfg.clone()),
                override_strategy: override_strategy.clone(),
            }) {
                Ok(ServiceResponse::Snapshot(snap)) => return Ok(snap),
                Ok(ServiceResponse::Err(e)) => return Err(e),
                Ok(_) => {
                    return Err(loc(
                        "Неожиданный ответ службы Foidy OpenWay",
                        "Unexpected response from Foidy OpenWay service",
                    )
                    .to_string())
                }
                Err(_) => {
                    self.service_connected.store(false, Ordering::SeqCst);
                }
            }
        }

        if is_process_elevated() {
            return self.local.start(cfg, override_strategy);
        }

        Err(loc(
            "Служба Foidy OpenWay не запущена. Нажмите «Установить службу» на главном экране.",
            "Foidy OpenWay service is not running. Click \"Install Service\" on the Home screen.",
        )
        .to_string())
    }

    pub fn stop(&self) -> EngineSnapshot {
        if self.should_use_service() {
            if let Ok(ServiceResponse::Snapshot(snap)) = call_service_raw(ServiceRequest::StopEngine) {
                return snap;
            }
            self.service_connected.store(false, Ordering::SeqCst);
        }
        self.local.stop()
    }

    pub fn hot_reload_config(&self, cfg: &AppConfig) {
        if self.should_use_service() {
            if call_service_raw(ServiceRequest::HotReloadConfig {
                config: Box::new(cfg.clone()),
            })
            .is_ok()
            {
                return;
            }
            self.service_connected.store(false, Ordering::SeqCst);
        }
        if is_process_elevated() {
            self.local.hot_reload_config(cfg);
        }
    }

    pub fn hot_swap_strategy(
        &self,
        cfg: &AppConfig,
        strategy: StrategyProfile,
    ) -> Result<(), String> {
        if self.should_use_service() {
            match call_service_raw(ServiceRequest::HotSwapStrategy {
                config: Box::new(cfg.clone()),
                strategy: strategy.clone(),
            }) {
                Ok(ServiceResponse::Ok) => return Ok(()),
                Ok(ServiceResponse::Err(e)) => return Err(e),
                Ok(_) => return Err("Unexpected service response".to_string()),
                Err(e) => {
                    self.service_connected.store(false, Ordering::SeqCst);
                    if !is_process_elevated() {
                        return Err(e);
                    }
                }
            }
        }
        if is_process_elevated() {
            return self.local.hot_swap_strategy(cfg, strategy);
        }
        Err(loc(
            "Служба Foidy OpenWay не запущена.",
            "Foidy OpenWay service is not running.",
        )
        .to_string())
    }

    pub fn observed_typical_hops(&self) -> Option<u8> {
        if self.should_use_service() {
            if let Ok(ServiceResponse::OptionU8(v)) =
                call_service_raw(ServiceRequest::ObservedTypicalHops)
            {
                return v;
            }
            self.service_connected.store(false, Ordering::SeqCst);
        }
        self.local.observed_typical_hops()
    }

    pub fn get_filter_summary(&self) -> String {
        if self.should_use_service() {
            if let Ok(ServiceResponse::Text(s)) = call_service_raw(ServiceRequest::GetFilterSummary)
            {
                return s;
            }
            self.service_connected.store(false, Ordering::SeqCst);
        }
        self.local.get_filter_summary()
    }

    pub fn get_logs(&self) -> Vec<LogEntry> {
        if self.should_use_service() {
            if let Ok(ServiceResponse::Logs(logs)) = call_service_raw(ServiceRequest::GetLogs) {
                return logs;
            }
            self.service_connected.store(false, Ordering::SeqCst);
        }
        self.local.get_logs()
    }

    pub fn clear_logs(&self) {
        if self.should_use_service() {
            if call_service_raw(ServiceRequest::ClearLogs).is_ok() {
                return;
            }
            self.service_connected.store(false, Ordering::SeqCst);
        }
        self.local.clear_logs();
    }

    pub fn get_recent_domains(&self) -> Vec<RecentDomainEntry> {
        if self.should_use_service() {
            if let Ok(ServiceResponse::RecentDomains(items)) =
                call_service_raw(ServiceRequest::GetRecentDomains)
            {
                return items;
            }
            self.service_connected.store(false, Ordering::SeqCst);
        }
        self.local.get_recent_domains()
    }

    pub fn clear_recent_domains(&self) {
        if self.should_use_service() {
            if call_service_raw(ServiceRequest::ClearRecentDomains).is_ok() {
                return;
            }
            self.service_connected.store(false, Ordering::SeqCst);
        }
        self.local.clear_recent_domains();
    }

    pub fn push_log(&self, level: &str, message: impl Into<String>) {
        let msg = message.into();
        if self.should_use_service() {
            if call_service_raw(ServiceRequest::PushLog {
                level: level.to_string(),
                message: msg.clone(),
            })
            .is_ok()
            {
                return;
            }
            self.service_connected.store(false, Ordering::SeqCst);
        }
        self.local.push_log(level, msg);
    }

    pub async fn install_driver(&self) -> Result<DriverStatus, String> {
        if self.should_use_service() {
            let res = tokio::task::spawn_blocking(|| call_service_raw(ServiceRequest::InstallDriver))
                .await
                .map_err(|e| e.to_string())?;
            match res {
                Ok(ServiceResponse::Driver(st)) => return Ok(st),
                Ok(ServiceResponse::Err(e)) => return Err(e),
                Ok(_) => {}
                Err(_) => {
                    self.service_connected.store(false, Ordering::SeqCst);
                }
            }
        }
        download_and_install_driver().await
    }

    pub fn emergency_reset_driver(&self) -> Result<String, String> {
        if self.should_use_service() {
            match call_service_raw(ServiceRequest::EmergencyResetDriver) {
                Ok(ServiceResponse::Text(msg)) => return Ok(msg),
                Ok(ServiceResponse::Err(e)) => return Err(e),
                Ok(_) => {}
                Err(_) => {
                    self.service_connected.store(false, Ordering::SeqCst);
                }
            }
        }
        let _ = self.local.stop();
        let msg = emergency_reset_network_driver()?;
        self.local.push_log("warn", &msg);
        Ok(msg)
    }

    pub fn reset_hosts(&self) -> Result<HostsResetResult, String> {
        if self.should_use_service() {
            let backup_path = save_hosts_backup_to_desktop()?;
            match call_service_raw(ServiceRequest::ResetHostsOnly) {
                Ok(ServiceResponse::Hosts(status)) => {
                    crate::benchmark::clear_youtube_ggc_cache();
                    return Ok(HostsResetResult {
                        backup_path,
                        status,
                    });
                }
                Ok(ServiceResponse::Err(e)) => return Err(e),
                Ok(_) => {}
                Err(_) => {
                    self.service_connected.store(false, Ordering::SeqCst);
                }
            }
        }
        reset_hosts_to_default()
    }

    pub fn write_hosts_content(&self, content: &str) -> Result<(HostsStatus, String), String> {
        if self.should_use_service() {
            match call_service_raw(ServiceRequest::WriteHostsContent {
                content: content.to_string(),
            }) {
                Ok(ServiceResponse::Hosts(status)) => {
                    crate::benchmark::clear_youtube_ggc_cache();
                    return Ok((status, "service".to_string()));
                }
                Ok(ServiceResponse::Err(e)) => {
                    if !e.contains("unknown variant") && !e.contains("Invalid request") {
                        return Err(e);
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    self.service_connected.store(false, Ordering::SeqCst);
                }
            }
        }
        if is_process_elevated() {
            let status = crate::hosts::write_hosts_content_direct(content)?;
            Ok((status, "direct".to_string()))
        } else {
            let status = crate::hosts::apply_hosts_via_uac_helper(content)?;
            Ok((status, "uac".to_string()))
        }
    }

    pub fn stop_conflicting_dpi_tools(&self) -> Result<Vec<String>, String> {
        if self.should_use_service() {
            match call_service_raw(ServiceRequest::StopConflictingDpiTools) {
                Ok(ServiceResponse::StringList(stopped)) => return Ok(stopped),
                Ok(ServiceResponse::Err(e)) => return Err(e),
                Ok(_) => {}
                Err(_) => {
                    self.service_connected.store(false, Ordering::SeqCst);
                }
            }
        }
        stop_conflicting_dpi_tools()
    }

    pub fn stop_conflicting_vpn_tools(
        &self,
        user_proxy_active: bool,
    ) -> Result<Vec<String>, String> {
        if self.should_use_service() {
            match call_service_raw(ServiceRequest::StopConflictingVpnTools { user_proxy_active }) {
                Ok(ServiceResponse::StringList(stopped)) => return Ok(stopped),
                Ok(ServiceResponse::Err(e)) => {
                    // Gracefully fall back if an older installed service binary doesn't know this IPC variant yet.
                    if !e.contains("unknown variant") && !e.contains("Invalid request") {
                        return Err(e);
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    self.service_connected.store(false, Ordering::SeqCst);
                }
            }
        }
        stop_conflicting_vpn_tools(user_proxy_active)
    }

    pub fn check_driver_with_service_state(&self) -> DriverStatus {
        let mut st = check_driver_status();
        let svc = self.service_status();
        st.elevated = svc.connected || svc.fallback_elevated;
        st
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_client_app_data_dir_strictly() {
        assert!(validate_client_app_data_dir(
            r"C:\Users\Пользователь\AppData\Roaming\FoidyTechnologies\FoidyOpenWay"
        )
        .is_some());
        assert!(validate_client_app_data_dir(
            r"C:\Users\Alice\AppData\Roaming\FoidyTechnologies\FoidyOpenWay\..\Other"
        )
        .is_none());
        assert!(validate_client_app_data_dir(r"C:\Windows\System32").is_none());
        assert!(validate_client_app_data_dir(r"FoidyTechnologies\FoidyOpenWay").is_none());
        assert!(validate_client_app_data_dir(
            r"\\evil.example\share\FoidyTechnologies\FoidyOpenWay"
        )
        .is_none());
        assert!(validate_client_app_data_dir(
            r"\\?\C:\Users\Alice\AppData\Roaming\FoidyTechnologies\FoidyOpenWay"
        )
        .is_none());
        assert!(validate_client_app_data_dir("").is_none());
    }

    #[test]
    fn ipc_envelope_and_response_roundtrip_json() {
        let env = ServiceEnvelope {
            app_data_dir: r"C:\Users\Test\AppData\Roaming\FoidyTechnologies\FoidyOpenWay".into(),
            language: "ru".into(),
            request: ServiceRequest::PushLog {
                level: "info".into(),
                message: "Привет, служба!".into(),
            },
        };
        let encoded = serde_json::to_vec(&env).unwrap();
        let decoded: ServiceEnvelope = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.language, "ru");

        let resp = ServiceResponse::Pong {
            version: "1.0.0".into(),
            pid: 4242,
        };
        let r_enc = serde_json::to_vec(&resp).unwrap();
        let r_dec: ServiceResponse = serde_json::from_slice(&r_enc).unwrap();
        assert!(matches!(r_dec, ServiceResponse::Pong { pid: 4242, .. }));
    }
}
