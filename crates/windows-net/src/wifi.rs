//! Reads the currently connected Wi-Fi SSID on Windows for DNS Wi-Fi exclusion rules.

#[cfg(windows)]
pub fn current_wifi_ssid() -> Option<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new("netsh")
        .args(["wlan", "show", "interfaces"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_netsh_ssid(&text)
}

#[cfg(not(windows))]
pub fn current_wifi_ssid() -> Option<String> {
    None
}

pub fn parse_netsh_ssid(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        // Match "SSID : MyNetwork" while skipping "BSSID : ..."
        if let Some((key, val)) = trimmed.split_once(':') {
            if key.trim().eq_ignore_ascii_case("SSID") {
                let ssid = val.trim();
                if !ssid.is_empty() {
                    return Some(ssid.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssid_and_ignores_bssid() {
        let sample = "
    Name                   : Wi-Fi
    State                  : connected
    BSSID                  : aa:bb:cc:dd:ee:ff
    SSID                   : HomeFiber-5G
        ";
        assert_eq!(parse_netsh_ssid(sample).as_deref(), Some("HomeFiber-5G"));
    }
}
