use core_types::{now_ms, UpdateChannel, UpdateInfo, UpdateState};
use parking_lot::RwLock;
use serde::Deserialize;
use std::time::Duration;
use tracing::info;

pub const CURRENT_APP_VERSION: &str = "0.1.0";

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

/// Manages AdGuard Rust update channels (`Release`, `Beta`, `Nightly`) and update state transitions.
pub struct UpdaterService {
    manifest_base_url: Option<String>,
    state: RwLock<UpdateInfo>,
}

impl Default for UpdaterService {
    fn default() -> Self {
        Self::new(None, UpdateChannel::Release)
    }
}

impl UpdaterService {
    pub fn new(manifest_base_url: Option<String>, initial_channel: UpdateChannel) -> Self {
        Self {
            manifest_base_url,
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

        // If a remote manifest base URL is configured, query it first.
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
                    if manifest.version != st.current_version {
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
                        st.state = UpdateState::Idle;
                    }
                    return st.clone();
                }
            }
        }

        // Deterministic channel manifests for offline/review testing.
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
                st.release_notes = Some(
                    "• Streaming gzip/brotli HTML cosmetic injection\n• Improved WinDivert IPv6 handling\n• Lower memory usage in DNS cache"
                        .to_string(),
                );
                st.download_url = Some("https://github.com/adguard-rust/releases/0.2.0-beta.1".to_string());
                st.page_url = Some("https://adguard.com/versions/windows/beta.html".to_string());
                st.forced = false;
                st.major = false;
                st.state = UpdateState::Available;
            }
            UpdateChannel::Nightly => {
                st.available_version = Some("0.2.0-nightly.14".to_string());
                st.version_title = Some("AdGuard Rust 0.2.0 Nightly 14".to_string());
                st.release_notes = Some(
                    "• Experimental HTTP/3 QUIC interception preview\n• Anti-DPI ClientHello split improvements\n• Frequent updates; may be unstable"
                        .to_string(),
                );
                st.download_url = Some("https://github.com/adguard-rust/releases/0.2.0-nightly.14".to_string());
                st.page_url = Some("https://adguard.com/versions/windows/nightly.html".to_string());
                st.forced = false;
                st.major = true;
                st.state = UpdateState::Available;
            }
        }
        info!("Checked update channel {:?} -> state {:?}", channel, st.state);
        st.clone()
    }

    /// Simulates progressive download of the available update package.
    pub async fn download_update(&self) -> UpdateInfo {
        {
            let mut st = self.state.write();
            if st.available_version.is_none() {
                return st.clone();
            }
            st.state = UpdateState::Downloading;
            st.progress_pct = 10;
        }

        for pct in [35u8, 65, 90, 100] {
            tokio::time::sleep(Duration::from_millis(90)).await;
            self.state.write().progress_pct = pct;
        }

        let mut st = self.state.write();
        st.state = UpdateState::ReadyToUpdate;
        st.clone()
    }

    /// Applies the downloaded update state (in demo mode updates `current_version` cleanly).
    pub fn apply_update(&self) -> UpdateInfo {
        let mut st = self.state.write();
        if st.state == UpdateState::ReadyToUpdate {
            if let Some(new_ver) = st.available_version.take() {
                st.current_version = new_ver;
            }
            st.state = UpdateState::Idle;
            st.progress_pct = 0;
            st.version_title = Some("Updated successfully (backup recommended before switching channels)".to_string());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn channel_checks_and_state_machine_work() {
        let updater = UpdaterService::default();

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
}
