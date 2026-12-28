//! The server end of a named pipe: its security descriptor, each instance
//! made, a client waited for on one with an `OVERLAPPED` of its own, and
//! what Windows says of the client that connected.
//!
//! An instance is never waited on without an `OVERLAPPED` — Windows
//! documents a wait without one on an instance opened overlapped as
//! unsound (*may incorrectly report that the connect operation is
//! complete*) — and never disconnected to be used again: the handle a
//! client reached is the one read and written, and the next instance is
//! made before a connected one is handed out, so a client always finds one
//! listening and one client is one connection (`pipe::windows::Listener`).
#![expect(
    unsafe_code,
    reason = "a pipe's instances, descriptor and client are made and asked through Windows' C interface"
)]

use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::time::Duration;

use codec::wide::Wide;

use super::io::handle_of;
use crate::system::overlapped::{Event, On, code_of, waited};

/// Who may open a pipe, as Windows holds a security descriptor: read once
/// from SDDL and kept for every instance the pipe makes.
pub(crate) struct Descriptor(windows_sys::Win32::Security::PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is read-only once made, and freed once, on drop.
unsafe impl Send for Descriptor {}
// SAFETY: as above.
unsafe impl Sync for Descriptor {}

impl Descriptor {
    /// The descriptor `sddl` writes.
    ///
    /// # Errors
    ///
    /// Where Windows does not read it.
    pub(crate) fn from_sddl(sddl: &Wide) -> std::io::Result<Self> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: `sddl` ends in NUL; `descriptor` receives what Windows
        // allocates, freed on drop.
        let read = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if read == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion, freed once.
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.0) };
    }
}

/// A new instance of the pipe at `path`, overlapped, byte mode, refusing
/// clients from another machine, each direction holding `buffer` bytes,
/// opened only by whom `descriptor` admits — the first of its name where
/// `first`, so a pipe another process made already is refused.
///
/// # Errors
///
/// Where Windows refuses the instance.
pub(crate) fn instance(
    path: &Wide,
    descriptor: &Descriptor,
    first: bool,
    buffer: u32,
) -> std::io::Result<OwnedHandle> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let first = if first {
        FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        0
    };
    let open = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first;
    let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // SAFETY: `path` ends in NUL; `attributes` and its descriptor live
    // across the call.
    let handle = unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            open,
            mode,
            PIPE_UNLIMITED_INSTANCES,
            buffer,
            buffer,
            0,
            &raw const attributes,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: just made, and owned by nothing else.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Wait until a client has connected to the listening instance `pipe`, on
/// `event`, for as long as it takes or within `within`. A client connected
/// already, or one connected and gone — whose first read then says it is
/// gone — returns at once; nothing else does.
///
/// # Errors
///
/// `TimedOut` where no client came within `within`; where Windows refuses
/// the wait.
pub(crate) fn connected(
    pipe: &OwnedHandle,
    event: &Event,
    within: Option<Duration>,
) -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::{ERROR_NO_DATA, ERROR_PIPE_CONNECTED};
    use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
    let handle = handle_of(pipe);
    let waited = waited(On::File(handle), event, within, None, |overlapped| {
        // SAFETY: `handle` is open for the call, and `overlapped` outlives
        // the operation, which `waited` ends before it returns.
        unsafe { ConnectNamedPipe(handle, overlapped) }
    });
    match waited {
        Ok(_) => Ok(()),
        Err(error) if matches!(code_of(&error), Some(ERROR_PIPE_CONNECTED | ERROR_NO_DATA)) => {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// `act` run while this thread stands in for the client of the connected
/// instance `pipe` — at the level the client lent — and back to itself
/// after, acted or not, a panic in `act` among it.
///
/// A thread that cannot be itself again would go on with the client's
/// rights, so the process ends there, as Microsoft's documentation of
/// `RevertToSelf` asks. Until 2026-12-27 that failure was ignored (open
/// problem 561).
///
/// # Errors
///
/// Where Windows lends nothing: a client that sent nothing yet.
pub(crate) fn impersonating<T>(pipe: &OwnedHandle, act: impl FnOnce() -> T) -> std::io::Result<T> {
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    // SAFETY: `pipe` is an open server instance.
    if unsafe { ImpersonateNamedPipeClient(handle_of(pipe)) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let _itself_again = core::mem::DropGuard::new((), |()| reverted());
    Ok(act())
}

/// This thread itself again, or the process ended, said on standard error,
/// which a service's host keeps.
fn reverted() {
    use std::io::Write as _;
    use windows_sys::Win32::Security::RevertToSelf;
    // SAFETY: it takes nothing, and ends this thread's own impersonation.
    if unsafe { RevertToSelf() } != 0 {
        return;
    }
    let error = std::io::Error::last_os_error();
    let _said = writeln!(
        std::io::stderr(),
        "a thread could not leave its pipe client's identity, so the process ends: {error}"
    );
    std::process::abort();
}

/// The process id of the client connected to the instance `pipe`.
///
/// # Errors
///
/// Where Windows does not say.
pub(crate) fn client_process(pipe: &OwnedHandle) -> std::io::Result<u32> {
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    let mut process = 0u32;
    // SAFETY: `pipe` is an open instance; `process` receives the id.
    if unsafe { GetNamedPipeClientProcessId(handle_of(pipe), &raw mut process) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(process)
}

/// Check the owner on the connected handle itself before writing an Operations
/// request. A name lookup or a process ID can race a replacement server.
/// The owner is `caller`, the system, the administrators, or the account the
/// node serving `endpoint` is installed under: the service named as the
/// endpoint is (`service::account`), or the one serving the pipe where its
/// registration states the endpoint (`service::serving`); no other service's.
pub(crate) fn trusted_owner(
    pipe: &OwnedHandle,
    caller: &[u32],
    endpoint: &str,
) -> std::io::Result<()> {
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
    let mut owner = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: the connected pipe remains open. Windows returns a descriptor
    // and a borrowed owner pointer, valid until Descriptor frees it.
    let status = unsafe {
        GetSecurityInfo(
            handle_of(pipe),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status.cast_signed()));
    }
    let _owned = Descriptor(descriptor);
    // SAFETY: `owner` is null or the identifier Windows wrote within the
    // descriptor, which outlives the call.
    if unsafe { trusts(owner, caller, || super::service::account(endpoint)) } {
        return Ok(());
    }
    let serving = || super::service::serving(server_process(pipe)?, endpoint);
    // SAFETY: as above.
    if unsafe { trusts(owner, caller, serving) } {
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "untrusted Operations pipe owner: no service is registered to serve this endpoint \
         under that account; a node whose [operate] local changed is installed again",
    ))
}

/// The process id of the server of the instance `pipe`, by its client's end;
/// `None` where Windows does not say.
fn server_process(pipe: &OwnedHandle) -> Option<u32> {
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    let mut process = 0u32;
    // SAFETY: `pipe` is an open instance; `process` receives the id.
    let said = unsafe { GetNamedPipeServerProcessId(handle_of(pipe), &raw mut process) };
    (said != 0).then_some(process)
}

/// Whether `owner` is `caller`, the system, the administrators, or what
/// `installed` answers, the node's service account: asked only where the
/// owner is none of the others.
///
/// # Safety
///
/// `owner` is null or points at a security identifier alive for the call.
unsafe fn trusts(
    owner: windows_sys::Win32::Security::PSID,
    caller: &[u32],
    installed: impl FnOnce() -> Option<Vec<u32>>,
) -> bool {
    use windows_sys::Win32::Security::{
        EqualSid, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    if owner.is_null() {
        return false;
    }
    let is = |account: &[u32]| {
        // SAFETY: both are whole identifiers, compared and never modified.
        unsafe { EqualSid(owner, account.as_ptr().cast_mut().cast()) != 0 }
    };
    let known = |kind| {
        // SAFETY: `owner` is a whole identifier per the contract.
        unsafe { IsWellKnownSid(owner, kind) != 0 }
    };
    is(caller)
        || known(WinLocalSystemSid)
        || known(WinBuiltinAdministratorsSid)
        || installed().is_some_and(|account| is(&account))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::pipe::account::{account_identifier, running_as};

    fn trusted(owner: &str, installed: Option<&str>) -> bool {
        let named =
            |name: &str| account_identifier(name).expect("Windows' own account should be known");
        let owner = named(owner);
        let caller = running_as().expect("this process's account should be known");
        // SAFETY: `owner` is a whole identifier, alive for the call.
        unsafe {
            trusts(owner.as_ptr().cast_mut().cast(), &caller, || {
                installed.map(named)
            })
        }
    }

    #[test]
    fn the_account_the_node_is_installed_under_is_trusted_and_no_other_service_s() {
        // Two virtual accounts every Windows has: a node's own is one more.
        let (node, other) = ("NT SERVICE\\EventLog", "NT SERVICE\\Dnscache");

        assert!(trusted(node, Some(node)), "the node's own account");
        assert!(!trusted(other, Some(node)), "another service's pipe");
        assert!(!trusted(node, None), "no service of that name installed");
        assert!(trusted("NT AUTHORITY\\SYSTEM", None));
        assert!(trusted("BUILTIN\\Administrators", None));
        assert!(!trusted("NT AUTHORITY\\LOCAL SERVICE", None));
        assert!(!trusted("BUILTIN\\Users", None));
    }
}
