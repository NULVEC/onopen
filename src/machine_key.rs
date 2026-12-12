//! The machine secret `.onopen` files are sealed under, kept on this computer.
//!
//! Where: `%APPDATA%\onopen\key` on Windows; `$XDG_CONFIG_HOME/onopen/key`,
//! else `~/.config/onopen/key`, elsewhere. `ONOPEN_HOME` replaces the
//! directory (tests, portable installs).
//!
//! File: a first line naming the protection, then the secret.
//!
//! - `ONOPEN-KEY/1 dpapi` (Windows): the next line is the hex of a DPAPI blob
//!   (`CryptProtectData`, current user). Copying the file to another account
//!   or computer gives a blob nobody can unprotect.
//! - `ONOPEN-KEY/1 plain` (macOS, Linux): the next line is the
//!   [`MASTER_DIGITS`](crate::seal::MASTER_DIGITS) digits; the file is created
//!   with permissions 600.
//!
//! It is created the first time it is needed and never written again: losing
//! it means no report sealed under it can be opened, by anyone.

use crate::seal::{MasterSecret, to_hex};
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

const STAMP: &str = "ONOPEN-KEY/1";

/// Directory holding the key file, if one can be named on this system.
pub fn key_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("ONOPEN_HOME").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    if cfg!(windows) {
        return std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("onopen"));
    }
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir).join("onopen"));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("onopen"))
}

/// Path of the key file.
pub fn key_path() -> Result<PathBuf> {
    key_dir()
        .map(|d| d.join("key"))
        .context("no place to keep the onopen key: set ONOPEN_HOME")
}

/// The machine secret, if this computer has one already.
pub fn load() -> Result<Option<MasterSecret>> {
    load_from(&key_path()?)
}

/// The machine secret, created and stored on first use.
pub fn load_or_create() -> Result<MasterSecret> {
    let path = key_path()?;
    if let Some(master) = load_from(&path)? {
        return Ok(master);
    }
    let master = MasterSecret::generate()?;
    store(&path, &master)?;
    Ok(master)
}

pub fn load_from(path: &Path) -> Result<Option<MasterSecret>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let mut lines = text.lines();
    let head = lines.next().unwrap_or_default().trim();
    let body = lines.next().unwrap_or_default().trim();
    let digits = match head.strip_prefix(STAMP).map(str::trim) {
        Some("plain") => body.to_string(),
        Some("dpapi") => {
            let blob = hex_bytes(body).context("the onopen key file is damaged")?;
            String::from_utf8(dpapi::unprotect(&blob)?).context("the onopen key file is damaged")?
        }
        _ => bail!("{} is not an onopen key file", path.display()),
    };
    MasterSecret::from_digits(&digits).map(Some)
}

/// Write a new key file. Refuses to replace one that exists.
pub fn store(path: &Path, master: &MasterSecret) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let text = if cfg!(windows) {
        format!(
            "{STAMP} dpapi\n{}\n",
            to_hex(&dpapi::protect(master.digits().as_bytes())?)
        )
    } else {
        format!("{STAMP} plain\n{}\n", master.digits())
    };
    write_new(path, text.as_bytes()).with_context(|| format!("cannot write {}", path.display()))
}

/// Write a copy of the machine secret to `path`, unprotected, so the reports
/// it sealed survive a reinstall. The copy is a key file in the `plain` form
/// [`load_from`] reads: put it back at [`key_path`] (or point `ONOPEN_HOME` at
/// a folder holding it as `key`) to restore it. Refuses to replace a file.
pub fn export_to(path: &Path, master: &MasterSecret) -> Result<()> {
    let text = format!("{STAMP} plain\n{}\n", master.digits());
    write_new(path, text.as_bytes()).with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(unix)]
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(not(unix))]
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

#[cfg(windows)]
mod dpapi {
    use anyhow::{Result, bail};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    pub fn protect(data: &[u8]) -> Result<Vec<u8>> {
        call(data, true)
    }

    pub fn unprotect(data: &[u8]) -> Result<Vec<u8>> {
        call(data, false)
    }

    fn call(data: &[u8], protect: bool) -> Result<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(data.len())?,
            pbData: data.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: `input` points at `data`, alive for the call and only read;
        // `output` is filled by the system with a LocalAlloc'd buffer, copied
        // out and freed below. All optional pointers are null.
        let ok = unsafe {
            if protect {
                CryptProtectData(
                    &input,
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            } else {
                CryptUnprotectData(
                    &input,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            }
        };
        if ok == 0 || output.pbData.is_null() {
            bail!(
                "Windows refused to {} the onopen key (DPAPI): {}",
                if protect { "protect" } else { "unprotect" },
                std::io::Error::last_os_error()
            );
        }
        // SAFETY: the system returned `cbData` valid bytes at `pbData`.
        let bytes =
            unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
        // SAFETY: `pbData` was allocated by the system with LocalAlloc.
        unsafe { LocalFree(output.pbData.cast()) };
        Ok(bytes)
    }
}

#[cfg(not(windows))]
mod dpapi {
    use anyhow::{Result, bail};

    pub fn protect(_: &[u8]) -> Result<Vec<u8>> {
        bail!("DPAPI exists only on Windows")
    }

    pub fn unprotect(_: &[u8]) -> Result<Vec<u8>> {
        bail!("this onopen key was protected by Windows and can only be read there")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_key_reads_back_and_is_never_replaced() {
        let dir = std::env::temp_dir().join(format!("onopen-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("key");
        assert!(load_from(&path).unwrap().is_none());

        let master = MasterSecret::generate().unwrap();
        store(&path, &master).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains(master.digits()) || !cfg!(windows),
            "protected on Windows"
        );
        let back = load_from(&path).unwrap().unwrap();
        assert_eq!(back.digits(), master.digits());
        assert!(
            store(&path, &MasterSecret::generate().unwrap()).is_err(),
            "an existing key is never overwritten"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&path, "nonsense").unwrap();
        assert!(load_from(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
