use std::path::Path;
#[cfg(windows)]
use std::process::Command;

/// Checks if the Root CA with the given Common Name is installed in the Windows Root store.
pub fn is_ca_installed(common_name: &str) -> bool {
    #[cfg(windows)]
    {
        if let Ok(out) = Command::new("certutil")
            .args(["-user", "-store", "Root", common_name])
            .output()
        {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                return stdout.to_ascii_lowercase().contains(&common_name.to_ascii_lowercase());
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = common_name;
        false
    }
}

/// Installs the generated Root CA certificate into the Current User Trusted Root store.
pub fn install_ca_cert(ca_path: &Path) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        let path_str = ca_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Invalid CA certificate path"))?;
        let output = Command::new("certutil")
            .args(["-user", "-addstore", "Root", path_str])
            .output()?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            let out = String::from_utf8_lossy(&output.stdout);
            anyhow::bail!("certutil failed: {} {}", out.trim(), err.trim());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = ca_path;
        anyhow::bail!("Windows certificate store is only supported on Windows")
    }
}

/// Removes the local Root CA certificate from the Current User Trusted Root store.
pub fn uninstall_ca_cert(common_name: &str) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        let output = Command::new("certutil")
            .args(["-user", "-delstore", "Root", common_name])
            .output()?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            let out = String::from_utf8_lossy(&output.stdout);
            anyhow::bail!("certutil delete failed: {} {}", out.trim(), err.trim());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = common_name;
        anyhow::bail!("Windows certificate store is only supported on Windows")
    }
}
