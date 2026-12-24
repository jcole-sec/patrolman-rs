//! Digital signatures of program files

use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HWND, TRUST_E_BAD_DIGEST};
use windows::Win32::Foundation::{
    TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

use crate::types::BLANK;

/// Signed by someone that this computer trusts
pub const VALID: &str = "valid";
/// Not signed at all
pub const NONE: &str = "none";
/// Signed, but the file is not the one that was signed
pub const CHANGED: &str = "changed";
/// Signed, but not trusted by this computer, for example because the certificate is self-made
pub const NOT_TRUSTED: &str = "not trusted";

/// Check the signature of a program file. Files of Windows often have it not in the file, but in
/// a catalog. Nothing is sent over the network, so revoked certificates are not noticed.
pub fn check_signature(path: &Path) -> &'static str {
    let Ok(file) = File::open(path) else {
        return BLANK;
    };
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let name = PCWSTR(name.as_ptr());
    let handle = HANDLE(file.as_raw_handle());

    let result = verify_file(name, handle);
    if result == 0 {
        return VALID;
    }
    let in_catalog = [w!("SHA256"), w!("SHA1")]
        .into_iter()
        .filter_map(|algorithm| check_catalogs(name, handle, algorithm))
        .max();
    describe(result, in_catalog)
}

/// Combine the error for the signature inside a file with what its catalogs say: whether one of
/// them is valid, or `None` if the file is in no catalog
fn describe(error: i32, in_catalog: Option<bool>) -> &'static str {
    let not_signed = [
        TRUST_E_NOSIGNATURE.0,
        TRUST_E_PROVIDER_UNKNOWN.0,
        TRUST_E_SUBJECT_FORM_UNKNOWN.0,
    ]
    .contains(&error);
    match in_catalog {
        Some(true) => VALID,
        _ if error == TRUST_E_BAD_DIGEST.0 => CHANGED,
        None if not_signed => NONE,
        _ => NOT_TRUSTED,
    }
}

/// Check the signature inside a file. Returns 0 if it is valid, or the error of Windows.
fn verify_file(name: PCWSTR, file: HANDLE) -> i32 {
    let mut subject = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name,
        hFile: file,
        ..Default::default()
    };
    let subject = WINTRUST_DATA_0 {
        pFile: &mut subject,
    };
    // The name, the file and the subject live until the call returns
    unsafe { verify(WTD_CHOICE_FILE, subject) }
}

/// Look for catalogs with the hash of a file. Returns whether one of them has a valid signature,
/// or `None` if there are none.
fn check_catalogs(name: PCWSTR, file: HANDLE, algorithm: PCWSTR) -> Option<bool> {
    let mut admin = 0isize;
    if unsafe { CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, None) }.is_err() {
        return None;
    }
    let mut hash = [0u8; 64];
    let mut length = hash.len() as u32;
    let hashed = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            admin,
            file,
            &mut length,
            Some(hash.as_mut_ptr()),
            None,
        )
    };
    let mut valid = None;
    if hashed.is_ok() {
        let hash = &mut hash[..length as usize];
        // The hash can be in several catalogs. Asking for the next one releases the previous one.
        let mut catalog = 0isize;
        loop {
            let previous = (catalog != 0).then_some(&mut catalog as *mut isize);
            catalog = unsafe { CryptCATAdminEnumCatalogFromHash(admin, hash, None, previous) };
            if catalog == 0 {
                break;
            }
            valid = Some(verify_catalog(name, file, admin, catalog, hash) == Some(0));
            if valid == Some(true) {
                unsafe {
                    let _ = CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
                }
                break;
            }
        }
    }
    unsafe {
        let _ = CryptCATAdminReleaseContext(admin, 0);
    }
    valid
}

/// Check the signature of a catalog that has the hash of a file
fn verify_catalog(
    name: PCWSTR,
    file: HANDLE,
    admin: isize,
    catalog: isize,
    hash: &mut [u8],
) -> Option<i32> {
    let mut info = CATALOG_INFO {
        cbStruct: size_of::<CATALOG_INFO>() as u32,
        ..Default::default()
    };
    unsafe { CryptCATCatalogInfoFromContext(catalog, &mut info, 0) }.ok()?;
    // Entries of a catalog are named after the hash
    let tag: String = hash.iter().map(|byte| format!("{byte:02X}")).collect();
    let tag: Vec<u16> = tag.encode_utf16().chain([0]).collect();
    let mut subject = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
        pcwszMemberTag: PCWSTR(tag.as_ptr()),
        pcwszMemberFilePath: name,
        hMemberFile: file,
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: hash.len() as u32,
        hCatAdmin: admin,
        ..Default::default()
    };
    let subject = WINTRUST_DATA_0 {
        pCatalog: &mut subject,
    };
    // Everything that the subject points to lives until the call returns
    Some(unsafe { verify(WTD_CHOICE_CATALOG, subject) })
}

/// Let Windows check a signature, without any windows on the screen or network access
unsafe fn verify(choice: WINTRUST_DATA_UNION_CHOICE, subject: WINTRUST_DATA_0) -> i32 {
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: subject,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let nobody = HWND(-1isize as *mut _); // there is no user to ask
    let data_pointer = &raw mut data;
    let result = unsafe { WinVerifyTrust(nobody, &mut action, data_pointer.cast()) };
    // Release what was kept for this check
    unsafe {
        (*data_pointer).dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nobody, &mut action, data_pointer.cast());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn windows_file(name: &str) -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(name)
    }

    #[test]
    fn programs_of_windows_have_a_valid_signature() {
        // The signature is in the file for some and in a catalog for others
        for name in [
            "explorer.exe",
            "System32\\cmd.exe",
            "System32\\ntdll.dll",
            "System32\\svchost.exe",
            "System32\\whoami.exe",
        ] {
            assert_eq!(check_signature(&windows_file(name)), VALID, "{name}");
        }
    }

    #[test]
    fn signatures_in_files_and_catalogs_are_combined() {
        let self_made = -2146762487; // CERT_E_UNTRUSTEDROOT
        for (error, in_catalog, expected) in [
            (TRUST_E_NOSIGNATURE.0, None, NONE),
            (TRUST_E_NOSIGNATURE.0, Some(false), NOT_TRUSTED),
            (TRUST_E_NOSIGNATURE.0, Some(true), VALID),
            (TRUST_E_SUBJECT_FORM_UNKNOWN.0, None, NONE),
            (TRUST_E_BAD_DIGEST.0, None, CHANGED),
            (TRUST_E_BAD_DIGEST.0, Some(false), CHANGED),
            (self_made, None, NOT_TRUSTED),
            (self_made, Some(true), VALID),
        ] {
            assert_eq!(
                describe(error, in_catalog),
                expected,
                "{error} {in_catalog:?}"
            );
        }
    }

    #[test]
    fn unsigned_changed_and_missing_files_are_told_apart() {
        // This test program is not signed
        assert_eq!(check_signature(&std::env::current_exe().unwrap()), NONE);
        assert_eq!(check_signature(Path::new("C:\\missing\\a.exe")), BLANK);

        // The first page of code, so neither the headers nor the signature are damaged
        let mut content = std::fs::read(windows_file("System32\\ntdll.dll")).unwrap();
        content[0x2000] ^= 1;
        let path = std::env::temp_dir().join(format!("patrolman_test_{}.dll", std::process::id()));
        std::fs::write(&path, &content).unwrap();
        let changed = check_signature(&path);
        std::fs::write(&path, "text").unwrap();
        let text = check_signature(&path);
        std::fs::remove_file(&path).unwrap();
        assert_eq!((changed, text), (CHANGED, NONE));
    }
}
