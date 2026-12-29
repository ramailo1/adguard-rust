//! Manages the Windows Run registry entry for launching AdGuard Rust at sign-in.

/// Adds or removes the `AdGuardRust` entry in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
#[cfg(windows)]
pub fn set_run_on_startup(enabled: bool) -> anyhow::Result<()> {
    use winreg::enums::*;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu.create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")?;
    let value_name = "AdGuardRust";

    if enabled {
        let exe = std::env::current_exe()?;
        let cmd = format!("\"{}\"", exe.to_string_lossy());
        key.set_value(value_name, &cmd)?;
    } else {
        let _ = key.delete_value(value_name);
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn set_run_on_startup(_enabled: bool) -> anyhow::Result<()> {
    Ok(())
}

/// Registers or removes the `abp:` URL protocol handler (`HKCU\Software\Classes\abp`)
/// so `abp:subscribe?...` links open with AdGuard Rust.
#[cfg(windows)]
pub fn set_abp_protocol_handler(enabled: bool) -> anyhow::Result<()> {
    use winreg::enums::*;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let base = r"Software\Classes\abp";

    if enabled {
        let exe = std::env::current_exe()?;
        let (key, _) = hkcu.create_subkey(base)?;
        key.set_value("", &"URL:Adblock Plus Filter Subscription Protocol")?;
        key.set_value("URL Protocol", &"")?;
        let (cmd_key, _) = hkcu.create_subkey(format!(r"{base}\shell\open\command"))?;
        cmd_key.set_value("", &format!("\"{}\" \"%1\"", exe.to_string_lossy()))?;
    } else {
        let _ = hkcu.delete_subkey_all(base);
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn set_abp_protocol_handler(_enabled: bool) -> anyhow::Result<()> {
    Ok(())
}
