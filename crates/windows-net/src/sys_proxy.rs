use parking_lot::Mutex;
use std::sync::Arc;
use tracing::info;

#[derive(Debug, Clone, Default)]
struct SavedProxySettings {
    proxy_enable: u32,
    proxy_server: Option<String>,
    proxy_override: Option<String>,
}

/// Manages Windows System Proxy registry settings and restores them cleanly on disable/drop.
pub struct SystemProxyGuard {
    saved: Arc<Mutex<Option<SavedProxySettings>>>,
}

impl Default for SystemProxyGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemProxyGuard {
    pub fn new() -> Self {
        Self {
            saved: Arc::new(Mutex::new(None)),
        }
    }

    pub fn enable(&self, http_port: u16) -> anyhow::Result<()> {
        #[cfg(windows)]
        {
            use winreg::enums::*;
            use winreg::RegKey;

            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let (key, _) = hkcu.create_subkey(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            )?;

            // Snapshot original settings only once per active session.
            {
                let mut guard = self.saved.lock();
                if guard.is_none() {
                    let proxy_enable: u32 = key.get_value("ProxyEnable").unwrap_or(0);
                    let proxy_server: Option<String> = key.get_value("ProxyServer").ok();
                    let proxy_override: Option<String> = key.get_value("ProxyOverride").ok();
                    *guard = Some(SavedProxySettings {
                        proxy_enable,
                        proxy_server,
                        proxy_override,
                    });
                }
            }

            let proxy_addr = format!("127.0.0.1:{}", http_port);
            key.set_value("ProxyEnable", &1u32)?;
            key.set_value("ProxyServer", &proxy_addr)?;
            key.set_value("ProxyOverride", &"<local>;localhost;127.*")?;
            notify_wininet();
            info!("Windows System Proxy enabled -> {}", proxy_addr);
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = http_port;
            anyhow::bail!("System Proxy is only supported on Windows")
        }
    }

    pub fn disable(&self) {
        #[cfg(windows)]
        {
            use winreg::enums::*;
            use winreg::RegKey;

            let snapshot = self.saved.lock().take();
            if let Some(orig) = snapshot {
                let hkcu = RegKey::predef(HKEY_CURRENT_USER);
                if let Ok(key) = hkcu.open_subkey_with_flags(
                    "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                    KEY_SET_VALUE,
                ) {
                    let _ = key.set_value("ProxyEnable", &orig.proxy_enable);
                    match orig.proxy_server {
                        Some(v) => {
                            let _ = key.set_value("ProxyServer", &v);
                        }
                        None => {
                            let _ = key.delete_value("ProxyServer");
                        }
                    }
                    match orig.proxy_override {
                        Some(v) => {
                            let _ = key.set_value("ProxyOverride", &v);
                        }
                        None => {
                            let _ = key.delete_value("ProxyOverride");
                        }
                    }
                    notify_wininet();
                    info!("Windows System Proxy restored to original settings");
                }
            }
        }
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        self.disable();
    }
}

#[cfg(windows)]
fn notify_wininet() {
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null(),
            0,
        );
    }
}
