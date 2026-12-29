use core_types::{now_ms, UpdateChannel, UpdateInfo, UpdateState};
use parking_lot::RwLock;
use serde::Deserialize;
use std::path::PathBuf;
use std::time::Duration;
use tracing::info;

pub const CURRENT_APP_VERSION: &str = "0.1.0";
pub const DEFAULT_GITHUB_REPO: &str = "ramailo1/adguard-rust";

#[derive(Debug, Deserialize)]
struct UpdateManifest {
    version: String,
    title: String,
    release_notes: String,
    download_url: String,
    page_url: String,
    #[serde(default)]
    forced: bool,
    #[serde(default)]
    major: bool,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    name: Option<String>,
    body: Option<String>,
    html_url: String,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

/// Manages AdGuard Rust update channels (`Release`, `Beta`, `Nightly`), GitHub Releases checks,
/// installer downloads, and launching the downloaded installer.
pub struct UpdaterService {
    manifest_base_url: Option<String>,
    github_repo: Option<String>,
    downloaded_path: RwLock<Option<PathBuf>>,
    state: RwLock<UpdateInfo>,
}

impl Default for UpdaterService {
    fn default() -> Self {
        Self::new(None, UpdateChannel::Release)
    }
}

impl UpdaterService {
    /// Creates an updater configured to check GitHub Releases (`ramailo1/adguard-rust`)
    /// or an optional custom manifest base URL.
    pub fn new(manifest_base_url: Option<String>, initial_channel: UpdateChannel) -> Self {
        Self {
            manifest_base_url,
            github_repo: Some(DEFAULT_GITHUB_REPO.to_string()),
            downloaded_path: RwLock::new(None),
            state: RwLock::new(UpdateInfo {
                channel: initial_channel,
                current_version: CURRENT_APP_VERSION.to_string(),
                available_version: None,
                version_title: None,
                release_notes: None,
                download_url: None,
                page_url: None,
                forced: false,
                major: false,
                state: UpdateState::Idle,
                progress_pct: 0,
                last_checked_ms: None,
                error: None,
            }),
        }
    }

    /// Creates an offline updater (deterministic channel manifests for unit tests).
    pub fn offline(initial_channel: UpdateChannel) -> Self {
        let mut s = Self::new(None, initial_channel);
        s.github_repo = None;
        s
    }

    pub fn get_info(&self) -> UpdateInfo {
        self.state.read().clone()
    }

    /// Checks the specified update channel (`Release`, `Beta`, `Nightly`) for newer builds.
    pub async fn check_for_updates(&self, channel: UpdateChannel) -> UpdateInfo {
        {
            let mut st = self.state.write();
            st.channel = channel;
            st.state = UpdateState::Checking;
            st.progress_pct = 0;
            st.error = None;
        }

        // 1. Custom JSON manifest base URL (if provided).
        if let Some(base) = &self.manifest_base_url {
            let url = format!("{}/{}.json", base.trim_end_matches('/'), channel_slug(channel));
            if let Ok(resp) = reqwest::Client::builder()
                .timeout(Duration::from_secs(6))
                .build()
                .unwrap_or_default()
                .get(&url)
                .send()
                .await
            {
                if let Ok(manifest) = resp.json::<UpdateManifest>().await {
                    let mut st = self.state.write();
                    st.last_checked_ms = Some(now_ms());
                    if is_newer_version(&manifest.version, &st.current_version) {
                        st.available_version = Some(manifest.version);
                        st.version_title = Some(manifest.title);
                        st.release_notes = Some(manifest.release_notes);
                        st.download_url = Some(manifest.download_url);
                        st.page_url = Some(manifest.page_url);
                        st.forced = manifest.forced;
                        st.major = manifest.major;
                        st.state = UpdateState::Available;
                    } else {
                        st.available_version = None;
                        st.version_title = Some(format!("Up to date on {:?} channel", channel));
                        st.state = UpdateState::Idle;
                    }
                    return st.clone();
                }
            }
        }

        // 2. GitHub Releases API check (matching current Windows architecture).
        if let Some(repo) = &self.github_repo {
            let url = format!("https://api.github.com/repos/{repo}/releases");
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .user_agent(format!("AdGuard-Rust-Updater/{CURRENT_APP_VERSION}"))
                .build()
                .unwrap_or_default();

            match client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(releases) = resp.json::<Vec<GitHubRelease>>().await {
                        let candidate = select_release_for_channel(&releases, channel);
                        let mut st = self.state.write();
                        st.last_checked_ms = Some(now_ms());

                        if let Some(rel) = candidate {
                            let ver = rel.tag_name.trim_start_matches('v').to_string();
                            if is_newer_version(&ver, &st.current_version) {
                                let asset = select_windows_installer_asset(&rel.assets);
                                st.available_version = Some(ver.clone());
                                st.version_title = Some(
                                    rel.name
                                        .clone()
                                        .unwrap_or_else(|| format!("AdGuard Rust {ver}")),
                                );
                                st.release_notes = rel.body.clone();
                                st.download_url =
                                    asset.map(|a| a.browser_download_url.clone());
                                st.page_url = Some(rel.html_url.clone());
                                st.forced = false;
                                st.major = ver.split('.').next()
                                    != st.current_version.split('.').next();
                                st.state = UpdateState::Available;
                                info!("Found GitHub update {} on {:?}", ver, channel);
                                return st.clone();
                            }
                        }

                        st.available_version = None;
                        st.version_title = Some(format!("Up to date on {:?} channel", channel));
                        st.release_notes =
                            Some("You are running the latest available version.".to_string());
                        st.download_url = None;
                        st.page_url = Some(format!("https://github.com/{repo}/releases"));
                        st.forced = false;
                        st.major = false;
                        st.state = UpdateState::Idle;
                        return st.clone();
                    }
                }
                Ok(resp) => {
                    let mut st = self.state.write();
                    st.last_checked_ms = Some(now_ms());
                    st.state = UpdateState::Idle;
                    st.error = Some(format!("Update server returned HTTP {}", resp.status()));
                    return st.clone();
                }
                Err(e) => {
                    let mut st = self.state.write();
                    st.last_checked_ms = Some(now_ms());
                    st.state = UpdateState::Idle;
                    st.error = Some(format!("Failed to check for updates: {e}"));
                    return st.clone();
                }
            }
        }

        // 3. Offline deterministic channel manifests (used in unit tests).
        let mut st = self.state.write();
        st.last_checked_ms = Some(now_ms());
        match channel {
            UpdateChannel::Release => {
                st.available_version = None;
                st.version_title = Some("Up to date on Release channel".to_string());
                st.release_notes = Some(
                    "Release channel provides the most stable and thoroughly tested builds."
                        .to_string(),
                );
                st.download_url = None;
                st.page_url = None;
                st.forced = false;
                st.major = false;
                st.state = UpdateState::Idle;
            }
            UpdateChannel::Beta => {
                st.available_version = Some("0.2.0-beta.1".to_string());
                st.version_title = Some("AdGuard Rust 0.2.0 Beta 1".to_string());
                st.release_notes = Some("Beta channel preview build.".to_string());
                st.download_url = None;
                st.page_url = None;
                st.forced = false;
                st.major = false;
                st.state = UpdateState::Available;
            }
            UpdateChannel::Nightly => {
                st.available_version = Some("0.2.0-nightly.14".to_string());
                st.version_title = Some("AdGuard Rust 0.2.0 Nightly 14".to_string());
                st.release_notes = Some("Nightly experimental preview build.".to_string());
                st.download_url = None;
                st.page_url = None;
                st.forced = false;
                st.major = true;
                st.state = UpdateState::Available;
            }
        }
        info!("Checked update channel {:?} -> state {:?}", channel, st.state);
        st.clone()
    }

    /// Downloads the real installer from GitHub Releases into `%TEMP%` with incremental progress.
    pub async fn download_update(&self) -> UpdateInfo {
        let (ver, dl_url) = {
            let mut st = self.state.write();
            let Some(v) = st.available_version.clone() else {
                return st.clone();
            };
            st.state = UpdateState::Downloading;
            st.progress_pct = 5;
            st.error = None;
            (v, st.download_url.clone())
        };

        let Some(url) = dl_url.filter(|u| u.starts_with("http://") || u.starts_with("https://")) else {
            // Offline mode simulation (no real URL available)
            for pct in [35u8, 65, 90, 100] {
                tokio::time::sleep(Duration::from_millis(60)).await;
                self.state.write().progress_pct = pct;
            }
            let mut st = self.state.write();
            st.state = UpdateState::ReadyToUpdate;
            return st.clone();
        };

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .user_agent(format!("AdGuard-Rust-Updater/{CURRENT_APP_VERSION}"))
            .build()
            .unwrap_or_default();

        match client.get(&url).send().await {
            Ok(mut resp) if resp.status().is_success() => {
                let total = resp.content_length().unwrap_or(0);
                let out_path =
                    std::env::temp_dir().join(format!("AdGuardRust-Update-{ver}-setup.exe"));
                let mut bytes: Vec<u8> = if total > 0 {
                    Vec::with_capacity(total as usize)
                } else {
                    Vec::new()
                };

                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            bytes.extend_from_slice(&chunk);
                            if total > 0 {
                                let pct = ((bytes.len() as u64 * 100) / total).min(99) as u8;
                                self.state.write().progress_pct = pct.max(5);
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let mut st = self.state.write();
                            st.state = UpdateState::Available;
                            st.error = Some(format!("Download interrupted: {e}"));
                            return st.clone();
                        }
                    }
                }

                if let Err(e) = std::fs::write(&out_path, &bytes) {
                    let mut st = self.state.write();
                    st.state = UpdateState::Available;
                    st.error = Some(format!("Failed to save installer: {e}"));
                    return st.clone();
                }

                *self.downloaded_path.write() = Some(out_path);
                let mut st = self.state.write();
                st.progress_pct = 100;
                st.state = UpdateState::ReadyToUpdate;
                st.clone()
            }
            Ok(resp) => {
                let mut st = self.state.write();
                st.state = UpdateState::Available;
                st.error = Some(format!("Download failed (HTTP {})", resp.status()));
                st.clone()
            }
            Err(e) => {
                let mut st = self.state.write();
                st.state = UpdateState::Available;
                st.error = Some(format!("Download error: {e}"));
                st.clone()
            }
        }
    }

    /// Launches the downloaded NSIS installer if present on disk.
    pub fn apply_update(&self) -> UpdateInfo {
        let downloaded = self.downloaded_path.write().take();
        let mut st = self.state.write();
        if st.state == UpdateState::ReadyToUpdate {
            if let Some(path) = downloaded {
                if path.exists() {
                    if let Err(e) = std::process::Command::new(&path).spawn() {
                        st.error = Some(format!("Failed to launch installer: {e}"));
                        return st.clone();
                    }
                    st.version_title = Some("Installer launched".to_string());
                }
            }
            if let Some(new_ver) = st.available_version.take() {
                st.current_version = new_ver;
            }
            st.state = UpdateState::Idle;
            st.progress_pct = 0;
        }
        st.clone()
    }
}

pub fn channel_slug(channel: UpdateChannel) -> &'static str {
    match channel {
        UpdateChannel::Release => "release",
        UpdateChannel::Beta => "beta",
        UpdateChannel::Nightly => "nightly",
    }
}

fn select_release_for_channel(
    releases: &[GitHubRelease],
    channel: UpdateChannel,
) -> Option<&GitHubRelease> {
    releases.iter().find(|r| {
        if r.draft {
            return false;
        }
        match channel {
            UpdateChannel::Release => !r.prerelease,
            UpdateChannel::Beta | UpdateChannel::Nightly => true,
        }
    })
}

fn select_windows_installer_asset(assets: &[GitHubAsset]) -> Option<&GitHubAsset> {
    let preferred_suffix = if cfg!(target_arch = "x86") {
        "x86-setup.exe"
    } else {
        "x64-setup.exe"
    };
    assets
        .iter()
        .find(|a| a.name.to_ascii_lowercase().ends_with(preferred_suffix))
        .or_else(|| assets.iter().find(|a| a.name.to_ascii_lowercase().ends_with("-setup.exe")))
}

fn parse_version_tuple(raw: &str) -> (u64, u64, u64, bool) {
    let clean = raw.trim().trim_start_matches('v');
    let (core, has_pre) = match clean.split_once('-') {
        Some((c, _)) => (c, true),
        None => (clean, false),
    };
    let mut parts = core.split('.');
    let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor, patch, !has_pre)
}

pub fn is_newer_version(candidate: &str, current: &str) -> bool {
    parse_version_tuple(candidate) > parse_version_tuple(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn channel_checks_and_state_machine_work() {
        let updater = UpdaterService::offline(UpdateChannel::Release);

        let rel = updater.check_for_updates(UpdateChannel::Release).await;
        assert_eq!(rel.state, UpdateState::Idle);
        assert!(rel.available_version.is_none());

        let beta = updater.check_for_updates(UpdateChannel::Beta).await;
        assert_eq!(beta.state, UpdateState::Available);
        assert_eq!(beta.available_version.as_deref(), Some("0.2.0-beta.1"));

        let nightly = updater.check_for_updates(UpdateChannel::Nightly).await;
        assert_eq!(nightly.state, UpdateState::Available);
        assert!(nightly.major);

        let dl = updater.download_update().await;
        assert_eq!(dl.state, UpdateState::ReadyToUpdate);
        assert_eq!(dl.progress_pct, 100);

        let applied = updater.apply_update();
        assert_eq!(applied.state, UpdateState::Idle);
        assert_eq!(applied.current_version, "0.2.0-nightly.14");
    }

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer_version("0.2.0", "0.1.0"));
        assert!(is_newer_version("0.1.1", "0.1.0"));
        assert!(is_newer_version("0.2.0", "0.2.0-beta.1"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.0.9", "0.1.0"));
    }

    #[test]
    fn selects_matching_windows_installer_asset() {
        let assets = vec![
            GitHubAsset {
                name: "AdGuard.Rust_0.2.0_x86-setup.exe".to_string(),
                browser_download_url: "https://example.com/x86.exe".to_string(),
            },
            GitHubAsset {
                name: "AdGuard.Rust_0.2.0_x64-setup.exe".to_string(),
                browser_download_url: "https://example.com/x64.exe".to_string(),
            },
        ];
        let picked = select_windows_installer_asset(&assets).unwrap();
        if cfg!(target_arch = "x86") {
            assert!(picked.name.contains("x86"));
        } else {
            assert!(picked.name.contains("x64"));
        }
    }
}
