//! Owner-only access lists for private files and directories on Windows.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain(std::iter::once(0)).collect()
}

/// Copy a NUL-terminated wide string and free it with LocalFree.
///
/// # Safety
/// `string` must be a valid, NUL-terminated buffer allocated by LocalAlloc.
unsafe fn take_wide(string: *mut u16) -> String {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let mut length = 0;
        while *string.add(length) != 0 {
            length += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(string, length));
        LocalFree(string.cast());
        text
    }
}

/// The current user's SID in string form, for example `S-1-5-21-...`.
fn current_user_sid() -> Option<String> {
    // SAFETY: every pointer passed below refers to a live local; the token
    // handle is closed on every path and the SID string is freed by take_wide.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        // u64 storage keeps the TOKEN_USER header aligned.
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let user = &*(buffer.as_ptr().cast::<TOKEN_USER>());
        let mut string: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut string) == 0 || string.is_null() {
            return None;
        }
        Some(take_wide(string))
    }
}

fn apply(path: &Path, directory: bool) -> Result<(), String> {
    let sid = current_user_sid().ok_or("the current user could not be determined")?;
    // Protected DACL (no inherited entries): full control for the user and
    // SYSTEM only. A directory's entries pass to the files and folders in it.
    let flags = if directory { "OICI" } else { "" };
    let sddl = format!("D:P(A;{flags};FA;;;{sid})(A;{flags};FA;;;SY)");
    let sddl = wide(std::ffi::OsStr::new(&sddl));
    let target = wide(path.as_os_str());
    // SAFETY: the SDDL and path buffers are NUL-terminated and outlive the
    // calls; the descriptor is freed once the DACL has been applied.
    unsafe {
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(format!(
                "building the access list failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let got = GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
        let status = if got != 0 && present != 0 {
            SetNamedSecurityInfoW(
                target.as_ptr().cast_mut(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        } else {
            u32::MAX
        };
        LocalFree(descriptor);
        if status != 0 {
            return Err(format!("setting the access list failed (code {status})"));
        }
    }
    Ok(())
}

/// Limit `path` to the current user and SYSTEM. Best effort: failures are
/// logged, never returned.
pub(crate) fn restrict_to_owner(path: &Path, directory: bool) {
    if let Err(error) = apply(path, directory) {
        tracing::warn!(
            path = %path.display(),
            %error,
            "could not restrict file access to the current user"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;
    use windows_sys::Win32::Security::{
        ACL_SIZE_INFORMATION, AclSizeInformation, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, SE_DACL_PROTECTED,
    };

    /// Whether the DACL is protected, and the SID strings of its entries.
    fn read_dacl(path: &Path) -> (bool, Vec<String>) {
        let target = wide(path.as_os_str());
        // SAFETY: pointers refer to live locals; the descriptor returned by
        // GetNamedSecurityInfoW is freed at the end.
        unsafe {
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let status = GetNamedSecurityInfoW(
                target.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            );
            assert_eq!(status, 0);
            let mut control = 0u16;
            let mut revision = 0u32;
            assert_ne!(
                GetSecurityDescriptorControl(descriptor, &mut control, &mut revision),
                0
            );
            let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
            assert_ne!(
                GetAclInformation(
                    dacl,
                    (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                ),
                0
            );
            let mut sids = Vec::new();
            for index in 0..info.AceCount {
                let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                assert_ne!(GetAce(dacl, index, &mut ace), 0);
                // ACCESS_ALLOWED_ACE: header (4 bytes), mask (4), then the SID.
                let sid = ace.cast::<u8>().add(8).cast();
                let mut string: *mut u16 = std::ptr::null_mut();
                assert_ne!(ConvertSidToStringSidW(sid, &mut string), 0);
                sids.push(take_wide(string));
            }
            LocalFree(descriptor);
            (control & SE_DACL_PROTECTED != 0, sids)
        }
    }

    #[test]
    fn restricted_directory_has_a_protected_owner_and_system_only_dacl() {
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("private");
        std::fs::create_dir(&private).unwrap();
        apply(&private, true).unwrap();
        let file = private.join("file.txt");
        std::fs::write(&file, b"x").unwrap();

        let mut expected = vec![current_user_sid().unwrap(), "S-1-5-18".to_owned()];
        expected.sort();
        let (protected, mut sids) = read_dacl(&private);
        sids.sort();
        assert!(protected);
        assert_eq!(sids, expected);

        // New children inherit the same two entries.
        let (_, mut child) = read_dacl(&file);
        child.sort();
        assert_eq!(child, expected);

        // A file gets its own protected list.
        apply(&file, false).unwrap();
        assert!(read_dacl(&file).0);
    }
}
