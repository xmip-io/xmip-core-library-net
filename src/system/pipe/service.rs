//! The account a Windows service is installed under, by Windows' own
//! registration of that service: what a surface compares the owner of a
//! node's pipe with. Only an administrator installs a service, so another
//! program can neither take a node's service name nor say whose it is.
//!
//! A node whose endpoint `[operate] local` names otherwise than its service
//! is found by the process serving the pipe ([`serving`]): its service, where
//! that service's registration states the endpoint
//! ([`crate::pipe::ENDPOINT_VALUE`]). The process id only says which
//! registration to read; what is trusted is what that one states.
#![expect(
    unsafe_code,
    reason = "a service's registration is read through Windows' service manager C interface"
)]

use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_ENUM_PROCESS_INFO, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_QUERY_CONFIG,
    SERVICE_WIN32,
};

use super::account;

/// A handle the service manager opened, closed once, on drop.
struct Opened(SC_HANDLE);

impl Drop for Opened {
    fn drop(&mut self) {
        // SAFETY: opened by the service manager and closed here alone.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// The security identifier of the account the service `name` is installed
/// under; `None` where no service of that name is installed, the caller may
/// not read its registration, or its account is none Windows names by one —
/// the system itself, which every caller trusts already.
pub(crate) fn account(name: &str) -> Option<Vec<u32>> {
    let started_as = started_as(name)?;
    // An account of this machine is registered as `.\name`.
    let local = started_as.strip_prefix(".\\").unwrap_or(&started_as);
    account::account_identifier(local).ok()
}

/// The account of the service whose process is `process`, where its
/// registration states that it serves the local endpoint `endpoint`; `None`
/// where no service runs in that process or none there states it.
pub(crate) fn serving(process: u32, endpoint: &str) -> Option<Vec<u32>> {
    running()?
        .into_iter()
        .filter(|(_, at)| *at == process)
        .find(|(name, _)| {
            stated(name, crate::pipe::ENDPOINT_VALUE)
                .is_some_and(|serves| serves.eq_ignore_ascii_case(endpoint))
        })
        .and_then(|(name, _)| account(&name))
}

/// Each service running now and the process it runs in.
fn running() -> Option<Vec<(String, u32)>> {
    let access = SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE;
    // SAFETY: null names this machine and its active database.
    let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    let manager = opened(manager)?;
    let mut kept: Vec<u64> = Vec::new();
    // Asked for the size, then for the services; again where more started
    // between the two, which the few times bound.
    for _ in 0..4 {
        let room = u32::try_from(kept.len().checked_mul(8)?).ok()?;
        let (mut needed, mut count, mut resume) = (0u32, 0u32, 0u32);
        // SAFETY: `kept` has room for `room` bytes, aligned as the record
        // is; each count is written by the call and read after it.
        let listed = unsafe {
            EnumServicesStatusExW(
                manager.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                kept.as_mut_ptr().cast(),
                room,
                &raw mut needed,
                &raw mut count,
                &raw mut resume,
                std::ptr::null(),
            )
        };
        if listed != 0 {
            let first = kept.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
            // SAFETY: Windows wrote `count` records at the start of `kept`.
            let services = unsafe { std::slice::from_raw_parts(first, count as usize) };
            return Some(
                services
                    .iter()
                    .filter_map(|service| {
                        // SAFETY: a NUL-terminated string Windows wrote within
                        // `kept`, which outlives the read.
                        let name = unsafe { account::text_at(service.lpServiceName) }?;
                        Some((name, service.ServiceStatusProcess.dwProcessId))
                    })
                    .collect(),
            );
        }
        let whole = (room as usize).checked_add(needed as usize)?;
        kept = vec![0; whole.div_ceil(8)];
    }
    None
}

/// The text the registration of the service `name` states as `value`, which
/// only an administrator writes.
fn stated(name: &str, value: &str) -> Option<String> {
    let key = format!(r"SYSTEM\CurrentControlSet\Services\{name}");
    let (key, value) = (
        codec::wide::encode(&key).ok()?,
        codec::wide::encode(value).ok()?,
    );
    let mut text = [0u16; 512];
    let mut size = u32::try_from(size_of_val(&text)).ok()?;
    // SAFETY: two names that end in NUL, and `size` bytes of `text` to write;
    // Windows ends what it writes there with NUL.
    let read = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            text.as_mut_ptr().cast(),
            &raw mut size,
        )
    };
    // SAFETY: `text` holds the string Windows wrote, ended with NUL.
    (read == 0)
        .then(|| unsafe { account::text_at(text.as_ptr()) })
        .flatten()
}

/// The account name the registration of the service `name` states.
fn started_as(name: &str) -> Option<String> {
    let wide = codec::wide::encode(name).ok()?;
    // SAFETY: null names this machine and its active database.
    let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    let manager = opened(manager)?;
    // SAFETY: an open manager, and a name that ends in NUL.
    let service = unsafe { OpenServiceW(manager.0, wide.as_ptr(), SERVICE_QUERY_CONFIG) };
    let service = opened(service)?;

    let mut size = 0u32;
    // SAFETY: a null buffer of size 0 asks only for the size.
    unsafe { QueryServiceConfigW(service.0, std::ptr::null_mut(), 0, &raw mut size) };
    let mut kept = vec![0u64; (size as usize).div_ceil(8).max(1)];
    let config = kept.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: `kept` has room for `size` bytes, aligned as the record is.
    if unsafe { QueryServiceConfigW(service.0, config, size, &raw mut size) } == 0 {
        return None;
    }
    // SAFETY: Windows wrote the record at the start of `kept`.
    let stated = unsafe { (*config).lpServiceStartName };
    // SAFETY: null, or a NUL-terminated string Windows wrote within `kept`, which
    // outlives the read.
    unsafe { account::text_at(stated) }.filter(|account| !account.is_empty())
}

/// `handle`, closed on drop; `None` where it did not open.
fn opened(handle: SC_HANDLE) -> Option<Opened> {
    (!handle.is_null()).then_some(Opened(handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_nobody_installed_has_no_account() {
        assert_eq!(account("xmip-no-such-node-4711"), None);
        assert_eq!(account(""), None);
        assert_eq!(account("xmip\\node"), None, "a path names no service");
    }

    #[test]
    fn a_running_service_is_known_by_its_process_and_its_registration_is_read() {
        let services = running().expect("the running services should be listed");
        let (_, process) = services
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("EventLog"))
            .expect("the event log runs on every Windows");
        assert_ne!(*process, 0);
        assert_eq!(
            stated("EventLog", "ObjectName").as_deref(),
            Some(r"NT AUTHORITY\LocalService")
        );
        assert_eq!(stated("EventLog", crate::pipe::ENDPOINT_VALUE), None);
    }

    #[test]
    fn a_process_that_serves_no_registered_endpoint_is_nobodys() {
        let services = running().expect("the running services should be listed");
        for (_, process) in services {
            assert_eq!(serving(process, "xmip-no-such-endpoint-4711"), None);
        }
        assert_eq!(serving(std::process::id(), "eventlog"), None, "no service");
    }

    #[test]
    fn an_installed_service_answers_the_account_it_is_registered_under() {
        // The event log runs as LOCAL SERVICE on every Windows.
        let local_service = account::account_identifier("NT AUTHORITY\\LOCAL SERVICE")
            .expect("Windows' own account should be known");

        assert_eq!(account("EventLog"), Some(local_service));
    }
}
