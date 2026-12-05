//! Looks up Windows services: which process hosts one, which are running,
//! and how one is set up.
//!
//! The process lookup is used to trust only the DNS events that really come from the Windows DNS
//! Client service: any program can write events under the DNS Client ETW
//! provider's ID, but Windows stamps each event with the real writer's
//! process ID, which an ordinary program cannot fake.

#![allow(unsafe_code)]

use std::io;
use std::mem::size_of;

use windows::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_NAME, ERROR_MORE_DATA, ERROR_SERVICE_DOES_NOT_EXIST,
    HLOCAL, LocalFree,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{LookupAccountNameW, PSID, SID_NAME_USE};
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfig2W, QueryServiceConfigW,
    QueryServiceStatusEx, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACTIVE,
    SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_SID_INFO,
    SERVICE_STATUS_PROCESS, SERVICE_WIN32,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::core::{HRESULT, HSTRING, PCWSTR, PWSTR};

/// Name of the Windows DNS Client service.
pub const DNS_CLIENT_SERVICE: &str = "Dnscache";

/// Closes a service-control handle when dropped.
struct ServiceHandle(SC_HANDLE);

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenSCManagerW or OpenServiceW and is
        // closed exactly once, here. A failure to close cannot be handled.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

/// Returns the ID of the process hosting service `name`, or `None` if the
/// service does not exist, is not running, or cannot be queried.
///
/// Needs no administrator rights.
pub fn service_process_id(name: &str) -> Option<u32> {
    // SAFETY: null names select the local service control manager; no
    // pointers are kept after the call.
    let manager =
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.ok()?;
    let manager = ServiceHandle(manager);

    let name = HSTRING::from(name);
    // SAFETY: `name` is a valid null-terminated string that outlives the call.
    let service = unsafe { OpenServiceW(manager.0, &name, SERVICE_QUERY_STATUS) }.ok()?;
    let service = ServiceHandle(service);

    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    // SAFETY: the byte slice covers exactly `status`, a plain-data struct
    // that lives for the whole call, and is not used through any other
    // reference while the slice exists.
    let result = unsafe {
        let buffer = std::slice::from_raw_parts_mut(
            (&raw mut status).cast::<u8>(),
            size_of::<SERVICE_STATUS_PROCESS>(),
        );
        QueryServiceStatusEx(service.0, SC_STATUS_PROCESS_INFO, Some(buffer), &mut needed)
    };
    result.ok()?;
    (status.dwProcessId != 0).then_some(status.dwProcessId)
}

/// A running Windows service and the process it runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningService {
    /// The service's key, e.g. `wuauserv`.
    pub key: String,
    /// The name Windows shows, e.g. "Windows Update".
    pub display: String,
    /// The process it runs in (never 0).
    pub pid: u32,
}

/// How a service is set up, whether it runs now or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    /// The name Windows shows.
    pub display: String,
    /// Whether it runs in the real `System32\svchost.exe`.
    pub in_svchost: bool,
    /// The svchost group (the word after `-k`), in lower case: services of
    /// one group can end up in one process.
    pub group: Option<String>,
    /// Whether its process carries the service's own security ID, which a
    /// block needs.
    pub has_sid: bool,
    /// Whether Windows gives it a process of its own. Otherwise its process
    /// can also hold the other services of its group that have none.
    pub own_process: bool,
    /// Whether it runs as a copy for each signed-in user. The copies have no
    /// security ID, whatever `has_sid` says.
    pub per_user: bool,
}

/// Windows gives services a process of their own from this much memory (KB)
/// if the computer has no setting of its own.
const DEFAULT_SPLIT_KB: u32 = 3_670_016;

/// Service types (`winsvc.h`): a per-user service, and a copy of one.
const USER_SERVICE: u32 = 0x40;
const USER_SERVICE_COPY: u32 = 0x80;

/// Most characters Windows allows in a service's key.
const MAX_KEY: usize = 256;

/// Whether `key` can be a service's key. Refuses hidden characters: Windows
/// stops reading at a zero, so `Dnscache\0x` would be the real `Dnscache`
/// under a name no check knows.
pub fn is_service_key(key: &str) -> bool {
    !key.is_empty()
        && key.chars().count() <= MAX_KEY
        && !key.chars().any(|c| c.is_control() || c == '\\' || c == '/')
}

/// A number in the registry under `HKEY_LOCAL_MACHINE`, if it is there.
fn registry_number(key: &str, value: &str) -> Option<u32> {
    let (key, value) = (HSTRING::from(key), HSTRING::from(value));
    let mut number = 0u32;
    let mut size = u32::try_from(size_of::<u32>()).ok()?;
    // SAFETY: the strings and the number live for the call, and `size` is
    // the number's size.
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &value,
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut number).cast()),
            Some(&mut size),
        )
    };
    code.is_ok().then_some(number)
}

/// This computer's memory in KB; 0 if Windows won't say.
fn memory_kb() -> u64 {
    let mut status = MEMORYSTATUSEX {
        dwLength: u32::try_from(size_of::<MEMORYSTATUSEX>()).unwrap_or_default(),
        ..Default::default()
    };
    // SAFETY: `status` is valid for the call and says its own size.
    match unsafe { GlobalMemoryStatusEx(&mut status) } {
        Ok(()) => status.ullTotalPhys / 1024,
        Err(_) => 0,
    }
}

/// Whether Windows gives a service a process of its own: it is not marked to
/// stay together with its group, and there is enough memory.
fn has_own_process(kept_together: bool, memory_kb: u64, threshold_kb: u32) -> bool {
    !kept_together && memory_kb > u64::from(threshold_kb)
}

/// Attempts at reading the list while services keep starting.
const LIST_ATTEMPTS: usize = 5;

/// Most bytes a list or a service's settings may take.
const MAX_BYTES: u32 = 4 * 1024 * 1024;

fn is_code(error: &windows::core::Error, code: windows::Win32::Foundation::WIN32_ERROR) -> bool {
    error.code() == HRESULT::from_win32(code.0)
}

/// A buffer of at least `bytes` bytes, aligned for the structures Windows
/// writes into it.
fn aligned(bytes: u32) -> Vec<u64> {
    vec![0; (bytes.min(MAX_BYTES) as usize).div_ceil(size_of::<u64>())]
}

fn bytes_of(buffer: &mut [u64]) -> &mut [u8] {
    let len = size_of_val(buffer);
    // SAFETY: the slice covers exactly `buffer`, plain integers, and borrows
    // it for as long as it lives.
    unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast(), len) }
}

/// The text at `text`, or an empty one for a null pointer.
fn text_at(text: PWSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: Windows returned a null-terminated string inside a buffer the
    // caller keeps alive for this call.
    String::from_utf16_lossy(unsafe { text.as_wide() })
}

/// The running services. Needs no administrator rights.
pub fn running_services() -> io::Result<Vec<RunningService>> {
    // SAFETY: null names select the local service control manager.
    let manager = unsafe {
        OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        )
    }?;
    let manager = ServiceHandle(manager);
    let mut size = 128 * 1024;
    for _ in 0..LIST_ATTEMPTS {
        let mut buffer = aligned(size);
        let (mut needed, mut count, mut resume) = (0u32, 0u32, 0u32);
        // SAFETY: the buffer, the counters and the handle live for the call;
        // a null group name lists every service.
        let result = unsafe {
            EnumServicesStatusExW(
                manager.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(bytes_of(&mut buffer)),
                &mut needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };
        match result {
            Ok(()) => {
                let first = buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
                let services = (0..count as usize)
                    // SAFETY: Windows wrote `count` structures at the start
                    // of the aligned buffer; their strings point into it.
                    .map(|index| unsafe { &*first.add(index) })
                    .filter(|s| s.ServiceStatusProcess.dwProcessId != 0)
                    .map(|s| RunningService {
                        key: text_at(s.lpServiceName),
                        display: text_at(s.lpDisplayName),
                        pid: s.ServiceStatusProcess.dwProcessId,
                    })
                    .collect();
                return Ok(services);
            }
            // Room for what is missing, and for services starting meanwhile.
            Err(error) if is_code(&error, ERROR_MORE_DATA) && size < MAX_BYTES => {
                size = size.saturating_add(needed).saturating_add(16 * 1024);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(io::Error::other("the list of services kept changing"))
}

/// How the service `key` is set up; `None` if there is no such service.
/// Needs no administrator rights.
pub fn service_config(key: &str) -> io::Result<Option<ServiceConfig>> {
    if !is_service_key(key) {
        return Ok(None);
    }
    // SAFETY: null names select the local service control manager.
    let manager = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }?;
    let manager = ServiceHandle(manager);
    let name = HSTRING::from(key);
    // SAFETY: `name` is a valid null-terminated string for the call.
    let service = match unsafe { OpenServiceW(manager.0, &name, SERVICE_QUERY_CONFIG) } {
        Ok(service) => ServiceHandle(service),
        Err(error)
            if is_code(&error, ERROR_SERVICE_DOES_NOT_EXIST)
                || is_code(&error, ERROR_INVALID_NAME) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };

    let mut needed = 0u32;
    // SAFETY: asks only for the size.
    let sized = unsafe { QueryServiceConfigW(service.0, None, 0, &mut needed) };
    if let Err(error) = sized
        && !is_code(&error, ERROR_INSUFFICIENT_BUFFER)
    {
        return Err(error.into());
    }
    let mut buffer = aligned(needed);
    let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    let size = u32::try_from(size_of_val(buffer.as_slice())).map_err(io::Error::other)?;
    // SAFETY: the buffer is aligned and `size` bytes long.
    unsafe { QueryServiceConfigW(service.0, Some(config), size, &mut needed) }?;
    // SAFETY: Windows filled the structure; its strings point into `buffer`.
    let (image, display, kind) = unsafe {
        (
            text_at((*config).lpBinaryPathName),
            text_at((*config).lpDisplayName),
            (*config).dwServiceType.0,
        )
    };

    let mut sid = SERVICE_SID_INFO::default();
    // SAFETY: the byte slice covers exactly `sid`, a plain-data structure.
    let sid_bytes = unsafe {
        std::slice::from_raw_parts_mut((&raw mut sid).cast::<u8>(), size_of::<SERVICE_SID_INFO>())
    };
    // SAFETY: the handle is open and the buffer lives for the call.
    unsafe {
        QueryServiceConfig2W(
            service.0,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            Some(sid_bytes),
            &mut needed,
        )
    }?;

    let root = std::env::var("SystemRoot").unwrap_or_else(|_| String::from(r"C:\Windows"));
    Ok(Some(ServiceConfig {
        display,
        in_svchost: is_system_svchost(&image, &root),
        group: svchost_group(&image),
        // 1 = unrestricted, 3 = restricted; 0 = none.
        has_sid: sid.dwServiceSidType != 0,
        own_process: has_own_process(
            registry_number(
                &format!(r"SYSTEM\CurrentControlSet\Services\{key}"),
                "SvcHostSplitDisable",
            )
            .is_some_and(|value| value != 0),
            memory_kb(),
            registry_number(
                r"SYSTEM\CurrentControlSet\Control",
                "SvcHostSplitThresholdInKB",
            )
            .unwrap_or(DEFAULT_SPLIT_KB),
        ),
        per_user: kind & (USER_SERVICE | USER_SERVICE_COPY) != 0,
    }))
}

/// Whether a service's command line `image` runs `System32\svchost.exe`
/// under `system_root` (e.g. `C:\Windows`).
fn is_system_svchost(image: &str, system_root: &str) -> bool {
    let image = image.trim();
    let program = match image.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or_default(),
        None => image.split_whitespace().next().unwrap_or_default(),
    };
    let program = program.to_lowercase();
    let root = system_root.to_lowercase();
    let program = match program.strip_prefix("%systemroot%") {
        Some(rest) => format!("{root}{rest}"),
        None => program,
    };
    program == format!(r"{root}\system32\svchost.exe")
}

/// The svchost group in a service's command line: the word after `-k`.
fn svchost_group(image: &str) -> Option<String> {
    let mut words = image.split_whitespace();
    words.find(|word| *word == "-k")?;
    words.next().map(str::to_lowercase)
}

/// The security ID of the service `key` (`S-1-5-80-…`), the one Windows puts
/// on the service's process.
pub fn service_sid(key: &str) -> io::Result<String> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "not a service name");
    if !is_service_key(key) {
        return Err(invalid());
    }
    let account = HSTRING::from(format!(r"NT SERVICE\{key}"));
    // Larger than any SID (68 bytes) and any domain name.
    let mut sid = aligned(128);
    let mut domain = [0u16; 256];
    let (mut sid_size, mut domain_size) = (128u32, 256u32);
    let mut kind = SID_NAME_USE::default();
    let psid = PSID(sid.as_mut_ptr().cast());
    // SAFETY: every buffer lives for the call and is as long as its size
    // says.
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            &account,
            Some(psid),
            &mut sid_size,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_size,
            &mut kind,
        )
    }?;
    let mut text = PWSTR::null();
    // SAFETY: `psid` holds the SID written above.
    unsafe { ConvertSidToStringSidW(psid, &mut text) }?;
    let sid = text_at(text);
    // SAFETY: allocated by ConvertSidToStringSidW; freed once.
    unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
    // Only a service's own ID may come back.
    if sid.starts_with("S-1-5-80-") {
        Ok(sid)
    } else {
        Err(invalid())
    }
}

/// `display` without the ending Windows adds to per-user services, e.g.
/// `_2891cafa`.
pub fn friendly_name(display: &str) -> String {
    match display.rsplit_once('_') {
        Some((name, ending))
            if !name.is_empty()
                && ending.len() >= 4
                && ending.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            name.to_owned()
        }
        _ => display.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_dns_client_service() {
        let pid = service_process_id(DNS_CLIENT_SERVICE).expect("Dnscache is running");
        assert!(pid > 4, "unexpected PID {pid}");
    }

    #[test]
    fn unknown_service_returns_none() {
        assert_eq!(service_process_id("Whereabouts-NoSuchService"), None);
    }

    #[test]
    fn the_running_list_agrees_with_dnscache() {
        let list = running_services().unwrap();
        let dns = list
            .iter()
            .find(|s| s.key.eq_ignore_ascii_case(DNS_CLIENT_SERVICE))
            .expect("Dnscache is running");
        assert_eq!(Some(dns.pid), service_process_id(DNS_CLIENT_SERVICE));
        assert!(!dns.display.is_empty());
        assert!(list.iter().all(|s| s.pid != 0 && !s.key.is_empty()));
    }

    #[test]
    fn dnscache_is_in_svchost_with_a_sid() {
        let config = service_config(DNS_CLIENT_SERVICE).unwrap().unwrap();
        assert!(config.in_svchost && config.has_sid);
        assert_eq!(config.group.as_deref(), Some("networkservice"));
        assert!(!config.display.is_empty());
    }

    #[test]
    fn hidden_characters_never_name_a_real_service() {
        // Windows stops reading at the zero: this would be the real one.
        for name in ["Dnscache\0x", "Dnscache\0", "Dns\ncache", "a/b", r"a\b", ""] {
            assert!(service_config(name).unwrap().is_none(), "{name:?}");
            assert!(service_sid(name).is_err(), "{name:?}");
        }
        assert!(service_config(&"x".repeat(257)).unwrap().is_none());
    }

    #[test]
    fn services_windows_keeps_together_are_told_apart() {
        // Marked to stay in one process on every Windows 10 and 11.
        let rpc = service_config("RpcSs").unwrap().unwrap();
        assert!(!rpc.own_process);
        assert!(!rpc.per_user);
    }

    #[test]
    fn little_memory_puts_every_service_together() {
        // (marked to stay together, memory, threshold), in KB.
        assert!(has_own_process(false, 16_000_000, 3_670_016));
        assert!(!has_own_process(true, 16_000_000, 3_670_016));
        assert!(!has_own_process(false, 3_670_016, 3_670_016));
        assert!(!has_own_process(false, 2_000_000, 3_670_016));
    }

    #[test]
    fn a_missing_service_is_none() {
        assert!(
            service_config("Whereabouts-NoSuchService")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn trusted_installers_sid_is_the_known_one() {
        assert_eq!(
            service_sid("TrustedInstaller").unwrap(),
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        );
    }

    #[test]
    fn a_made_up_account_has_no_service_sid() {
        // Only a service's own account may come back, whatever the text.
        assert!(service_sid("").is_err());
        assert!(service_sid(r"x\..\Administrator").is_err());
    }

    #[test]
    fn per_user_endings_are_removed() {
        assert_eq!(
            friendly_name("User Data Access_2891cafa"),
            "User Data Access"
        );
        assert_eq!(friendly_name("My_Service"), "My_Service");
        assert_eq!(friendly_name("A_12"), "A_12");
        assert_eq!(friendly_name("_2891cafa"), "_2891cafa");
    }

    #[test]
    fn only_the_real_svchost_counts() {
        let root = r"C:\Windows";
        let real = |image: &str| is_system_svchost(image, root);
        assert!(real(r"C:\Windows\System32\svchost.exe -k netsvcs -p"));
        assert!(real(r"c:\windows\system32\SVCHOST.EXE"));
        assert!(real(r#""C:\Windows\System32\svchost.exe" -k netsvcs"#));
        assert!(real(r"%SystemRoot%\system32\svchost.exe -k netsvcs -p"));
        assert!(!real(r"C:\Temp\svchost.exe -k netsvcs"));
        assert!(!real(r"C:\Windows\System32\svchost.exe.bak -k x"));
        assert!(!real(
            r"C:\Windows\System32\other.exe C:\Windows\System32\svchost.exe"
        ));
        assert!(!real(r"svchost.exe"));
        assert!(!real(""));
    }

    #[test]
    fn the_group_is_the_word_after_k() {
        assert_eq!(
            svchost_group(r"C:\Windows\System32\svchost.exe -k NetworkService -p").as_deref(),
            Some("networkservice")
        );
        assert_eq!(svchost_group(r"C:\Windows\System32\svchost.exe"), None);
        assert_eq!(svchost_group(r"C:\Windows\System32\svchost.exe -k"), None);
    }
}
