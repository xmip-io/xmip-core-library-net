//! The account a Windows service is installed under, by Windows' own
//! registration of that service: what a surface compares the owner of a
//! node's pipe with. Only an administrator installs a service, so another
//! program can neither take a node's service name nor say whose it is.
#![expect(
    unsafe_code,
    reason = "a service's registration is read through Windows' service manager C interface"
)]

use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW,
    SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_QUERY_CONFIG,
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
    fn an_installed_service_answers_the_account_it_is_registered_under() {
        // The event log runs as LOCAL SERVICE on every Windows.
        let local_service = account::account_identifier("NT AUTHORITY\\LOCAL SERVICE")
            .expect("Windows' own account should be known");

        assert_eq!(account("EventLog"), Some(local_service));
    }
}
