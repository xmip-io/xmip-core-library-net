//! The accounts a pipe's descriptor admits, its client runs as and this
//! process runs as: the token a client lent read on the thread standing in
//! for it, this process's own token, the account a security identifier
//! names, and the identifier of an account named.
#![expect(
    unsafe_code,
    reason = "tokens and accounts are read through Windows' security C interface"
)]

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};

use crate::NetError;

/// The calling thread's impersonation token, as a pipe's client lent it:
/// the security identifier of its user and the level it was lent at
/// (`SECURITY_IMPERSONATION_LEVEL`). Opened as the process, since a token
/// lent for identification alone cannot open itself.
///
/// # Errors
///
/// Where the thread impersonates nobody, or Windows does not say.
pub(crate) fn impersonated() -> Result<(Vec<u32>, i32), NetError> {
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: takes nothing; a pseudo-handle needs no closing.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: the current thread's pseudo-handle, and a place for the token.
    if unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &raw mut token) } == 0 {
        return Err(unknown("the thread holds no caller's token"));
    }
    let read = user_and_level(token);
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(token) };
    read
}

/// The security identifier of the account this process runs as: its own
/// token's user, by the operating system's word, never the environment's.
///
/// # Errors
///
/// Where Windows does not say.
pub(crate) fn running_as() -> Result<Vec<u32>, NetError> {
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: takes nothing; a pseudo-handle needs no closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the current process's pseudo-handle, and a place for the token.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(unknown("this process's token does not open"));
    }
    let read = user(token);
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(token) };
    read
}

fn user_and_level(token: HANDLE) -> Result<(Vec<u32>, i32), NetError> {
    use windows_sys::Win32::Security::{GetTokenInformation, TokenImpersonationLevel};
    let sid = user(token)?;
    let mut level = 0i32;
    let mut written = 0u32;
    // SAFETY: `level` is the SECURITY_IMPERSONATION_LEVEL Windows writes.
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenImpersonationLevel,
            (&raw mut level).cast(),
            4,
            &raw mut written,
        )
    };
    if read == 0 {
        return Err(unknown("the caller's token names no level"));
    }
    Ok((sid, level))
}

/// The security identifier of the user `token` names.
fn user(token: HANDLE) -> Result<Vec<u32>, NetError> {
    use windows_sys::Win32::Security::{GetLengthSid, GetTokenInformation, TOKEN_USER, TokenUser};
    let mut size = 0u32;
    // SAFETY: a null buffer of size 0 asks only for the size.
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &raw mut size) };
    let mut user = vec![0u64; (size as usize).div_ceil(8).max(1)];
    // SAFETY: `user` has room for `size` bytes, aligned for a TOKEN_USER.
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            user.as_mut_ptr().cast(),
            size,
            &raw mut size,
        )
    };
    if read == 0 {
        return Err(unknown("the caller's token names no user"));
    }
    // SAFETY: Windows wrote a TOKEN_USER at the start of `user`, aligned
    // for it as a `u64` buffer is.
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: `sid` points at the identifier Windows wrote within `user`.
    let length = unsafe { GetLengthSid(sid) } as usize;
    let mut words = vec![0u32; length.div_ceil(4)];
    // SAFETY: the identifier lies within `user`, `length` bytes long;
    // `words` has room for them and is apart from it.
    unsafe {
        std::ptr::copy_nonoverlapping(sid.cast::<u8>(), words.as_mut_ptr().cast::<u8>(), length);
    }
    Ok(words)
}

/// The level a client lends its token at to be identified and nothing
/// more (`SecurityIdentification`).
pub const IDENTIFICATION: i32 = windows_sys::Win32::Security::SecurityIdentification;

/// The account `sid` names, `DOMAIN\user` as Windows writes it in a login.
///
/// # Errors
///
/// Where Windows knows no account by it.
pub(crate) fn account_name(sid: &[u32]) -> Result<String, NetError> {
    use windows_sys::Win32::Security::LookupAccountSidW;
    let pointer = sid.as_ptr().cast_mut().cast();
    let (mut name_size, mut domain_size, mut kind) = (0u32, 0u32, 0i32);
    // SAFETY: null buffers of size 0 ask only for the sizes.
    unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            pointer,
            std::ptr::null_mut(),
            &raw mut name_size,
            std::ptr::null_mut(),
            &raw mut domain_size,
            &raw mut kind,
        )
    };
    let mut name = vec![0u16; name_size.max(1) as usize];
    let mut domain = vec![0u16; domain_size.max(1) as usize];
    // SAFETY: each buffer has room for the characters its size says.
    let named = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            pointer,
            name.as_mut_ptr(),
            &raw mut name_size,
            domain.as_mut_ptr(),
            &raw mut domain_size,
            &raw mut kind,
        )
    };
    if named == 0 {
        return Err(unknown("no account has the caller's identifier"));
    }
    let (Some(name), Some(domain)) = (
        name.get(..name_size as usize),
        domain.get(..domain_size as usize),
    ) else {
        return Err(NetError::new(
            "Windows named the account past the room it was given",
        ));
    };
    let name = String::from_utf16_lossy(name);
    let domain = String::from_utf16_lossy(domain);
    Ok(if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    })
}

/// The security identifier of the account or group called `name`.
///
/// # Errors
///
/// Where Windows knows no account or group by that name, in words.
pub(crate) fn account_identifier(name: &str) -> Result<Vec<u32>, NetError> {
    use windows_sys::Win32::Security::LookupAccountNameW;
    let wide = codec::wide::encode(name)?;
    let (mut sid_size, mut domain_size, mut kind) = (0u32, 0u32, 0i32);
    // SAFETY: `wide` ends in NUL; null buffers of size 0 ask only for sizes.
    unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            wide.as_ptr(),
            std::ptr::null_mut(),
            &raw mut sid_size,
            std::ptr::null_mut(),
            &raw mut domain_size,
            &raw mut kind,
        )
    };
    let mut sid = vec![0u32; (sid_size as usize).div_ceil(4).max(1)];
    let mut domain = vec![0u16; domain_size.max(1) as usize];
    // SAFETY: each buffer has room for what its size says.
    let found = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            wide.as_ptr(),
            sid.as_mut_ptr().cast(),
            &raw mut sid_size,
            domain.as_mut_ptr(),
            &raw mut domain_size,
            &raw mut kind,
        )
    };
    if found == 0 {
        return Err(NetError::new(format!(
            "Windows knows no account or group called \"{name}\": {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(sid)
}

/// The security identifier of the account or group called `name`, as SDDL
/// writes one: `S-1-5-32-545`.
///
/// # Errors
///
/// Where Windows knows no account or group by that name, in words.
pub(crate) fn account_sid(name: &str) -> Result<String, NetError> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    let mut sid = account_identifier(name)?;
    let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: `sid` holds the identifier Windows wrote; `text` receives a
    // string Windows allocates, freed below.
    if unsafe { ConvertSidToStringSidW(sid.as_mut_ptr().cast(), &raw mut text) } == 0 {
        return Err(unknown("the identifier has no text"));
    }
    // SAFETY: Windows wrote a NUL-terminated string at `text`, alive until
    // it is freed below.
    let written = unsafe { text_at(text) };
    // SAFETY: allocated by ConvertSidToStringSidW, freed once.
    unsafe { LocalFree(text.cast()) };
    written.ok_or_else(|| NetError::new("Windows wrote no identifier"))
}

/// The text at `text`, up to its NUL; `None` for a null pointer.
///
/// # Safety
///
/// `text` is null or points at characters ending in NUL, readable for the
/// length of the call.
pub(crate) unsafe fn text_at(text: *const u16) -> Option<String> {
    if text.is_null() {
        return None;
    }
    let mut length = 0usize;
    loop {
        // SAFETY: per the contract, read up to its NUL and no further.
        let character = unsafe { *text.wrapping_add(length) };
        if character == 0 {
            break;
        }
        length = length.saturating_add(1);
    }
    // SAFETY: the `length` characters before the NUL, per the contract.
    let characters = unsafe { std::slice::from_raw_parts(text, length) };
    Some(codec::wide::decode_lossy(characters))
}

/// Windows' last error, as a refusal saying `what`.
fn unknown(what: &str) -> NetError {
    NetError::new(format!("{what}: {}", std::io::Error::last_os_error()))
}
