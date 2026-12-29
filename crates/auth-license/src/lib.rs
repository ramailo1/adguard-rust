use core_types::{
    now_ms, AuthProvider, AuthResult, AuthSessionStatus, LicenseState, LicenseStatus, LicenseType,
    SubscriptionInfo, SubscriptionState, TrialStatus,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use tracing::{info, warn};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable backend interface mirroring AdGuard v8.1 authentication, licensing, and subscription APIs.
pub trait LicenseBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;

    fn start_oauth_login<'a>(
        &'a self,
        provider: AuthProvider,
        email: String,
        password: String,
    ) -> BoxFuture<'a, AuthResult>;

    fn submit_two_factor_code<'a>(
        &'a self,
        session_id: String,
        code: String,
    ) -> BoxFuture<'a, AuthResult>;

    fn activate_license_key<'a>(
        &'a self,
        app_id: String,
        key: String,
    ) -> BoxFuture<'a, LicenseState>;

    fn check_license_status<'a>(
        &'a self,
        app_id: String,
        current: LicenseState,
    ) -> BoxFuture<'a, LicenseState>;

    fn start_trial<'a>(&'a self, app_id: String) -> BoxFuture<'a, LicenseState>;

    fn extend_trial_with_email<'a>(
        &'a self,
        app_id: String,
        email: String,
    ) -> BoxFuture<'a, LicenseState>;

    fn reset_license<'a>(&'a self, app_id: String) -> BoxFuture<'a, LicenseState>;
}

/// Returns whether active network protection is permitted under the given license state.
pub fn is_protection_allowed(state: &LicenseState) -> bool {
    matches!(state.status, LicenseStatus::Active | LicenseStatus::Trial)
}

// =============================================================================
// Production HTTP Backend Skeleton (AdGuard API Compatible)
// =============================================================================

#[derive(Debug, Serialize)]
struct StatusRequestDto {
    application_id: String,
    app_version: String,
    license_key: Option<String>,
    expired: bool,
    app_locale: String,
}

#[derive(Debug, Deserialize)]
struct ApplicationStatusDto {
    status: Option<String>,
    days_to_expire: Option<i32>,
    application_key: Option<String>,
    user_email: Option<String>,
    expiration_date: Option<u64>,
    license_max_computers_count: Option<u32>,
    license_computers_count: Option<u32>,
    license_type: Option<String>,
    is_license_life_time: Option<bool>,
    subscription_status: Option<String>,
}

/// Configurable HTTP backend ready to point at production AdGuard Auth & License endpoints.
pub struct AdGuardHttpBackend {
    pub auth_url: String,
    pub backend_url: String,
    client: reqwest::Client,
}

impl AdGuardHttpBackend {
    pub fn new(auth_url: String, backend_url: String) -> Self {
        Self {
            auth_url,
            backend_url,
            client: reqwest::Client::new(),
        }
    }

    fn map_dto(dto: ApplicationStatusDto, fallback_key: Option<String>) -> LicenseState {
        let status = match dto.status.as_deref() {
            Some("Active") => LicenseStatus::Active,
            Some("Trial") => LicenseStatus::Trial,
            Some("Expired") => LicenseStatus::Expired,
            Some("Blocked") => LicenseStatus::Blocked,
            Some("AlreadyActivated") => LicenseStatus::AlreadyActivated,
            Some("NotExist") => LicenseStatus::NotExist,
            _ => LicenseStatus::WrongKey,
        };
        let license_type = if dto.is_license_life_time.unwrap_or(false) {
            LicenseType::Lifetime
        } else {
            match dto.license_type.as_deref() {
                Some("Personal") => LicenseType::Personal,
                Some("Family") => LicenseType::Family,
                Some("Bonus") => LicenseType::Bonus,
                Some("Beta") => LicenseType::Beta,
                _ => LicenseType::Standard,
            }
        };
        let subscription = dto.subscription_status.as_deref().map(|s| SubscriptionInfo {
            state: match s {
                "ACTIVE" => SubscriptionState::Active,
                "PAST_DUE" => SubscriptionState::PastDue,
                "PAUSED" => SubscriptionState::Paused,
                _ => SubscriptionState::Deleted,
            },
            duration: "YEARLY".to_string(),
            next_bill_date_ms: dto.expiration_date,
        });

        LicenseState {
            status,
            license_type,
            license_key: dto.application_key.or(fallback_key),
            user_email: dto.user_email,
            trial_status: None,
            trial_extended: false,
            active_devices: dto.license_computers_count.unwrap_or(1),
            max_devices: dto.license_max_computers_count.unwrap_or(3),
            expiration_date_ms: dto.expiration_date,
            days_to_expire: dto.days_to_expire.unwrap_or(0),
            subscription,
            last_verified_ms: now_ms(),
            backend_mode: "AdGuardHttpBackend".to_string(),
            message: None,
        }
    }
}

impl LicenseBackend for AdGuardHttpBackend {
    fn backend_name(&self) -> &'static str {
        "AdGuardHttpBackend"
    }

    fn start_oauth_login<'a>(
        &'a self,
        provider: AuthProvider,
        email: String,
        _password: String,
    ) -> BoxFuture<'a, AuthResult> {
        let auth_url = self.auth_url.clone();
        Box::pin(async move {
            AuthResult {
                status: AuthSessionStatus::Pending,
                session_id: Some(format!("http-{}", now_ms())),
                email: Some(email),
                provider,
                message: Some(format!(
                    "OAuth endpoint configured at {}. Complete flow in browser.",
                    auth_url
                )),
                license: None,
            }
        })
    }

    fn submit_two_factor_code<'a>(
        &'a self,
        session_id: String,
        _code: String,
    ) -> BoxFuture<'a, AuthResult> {
        Box::pin(async move {
            AuthResult {
                status: AuthSessionStatus::InvalidTwoFactorCode,
                session_id: Some(session_id),
                email: None,
                provider: AuthProvider::Email,
                message: Some("Production 2FA endpoint requires live AdGuard credentials.".to_string()),
                license: None,
            }
        })
    }

    fn activate_license_key<'a>(
        &'a self,
        app_id: String,
        key: String,
    ) -> BoxFuture<'a, LicenseState> {
        let endpoint = format!("{}/status", self.backend_url.trim_end_matches('/'));
        let client = self.client.clone();
        Box::pin(async move {
            let body = StatusRequestDto {
                application_id: app_id,
                app_version: env!("CARGO_PKG_VERSION").to_string(),
                license_key: Some(key.clone()),
                expired: false,
                app_locale: "en".to_string(),
            };
            match client.post(&endpoint).json(&body).send().await {
                Ok(resp) if resp.status().is_success() => match resp.json::<ApplicationStatusDto>().await {
                    Ok(dto) => Self::map_dto(dto, Some(key)),
                    Err(e) => LicenseState {
                        status: LicenseStatus::WrongKey,
                        message: Some(format!("Failed to parse backend response: {}", e)),
                        backend_mode: "AdGuardHttpBackend".to_string(),
                        ..LicenseState::default()
                    },
                },
                Ok(resp) => LicenseState {
                    status: LicenseStatus::WrongKey,
                    message: Some(format!("License server returned HTTP {}", resp.status())),
                    backend_mode: "AdGuardHttpBackend".to_string(),
                    ..LicenseState::default()
                },
                Err(e) => LicenseState {
                    status: LicenseStatus::WrongKey,
                    message: Some(format!("Network error contacting {}: {}", endpoint, e)),
                    backend_mode: "AdGuardHttpBackend".to_string(),
                    ..LicenseState::default()
                },
            }
        })
    }

    fn check_license_status<'a>(
        &'a self,
        app_id: String,
        current: LicenseState,
    ) -> BoxFuture<'a, LicenseState> {
        if let Some(key) = current.license_key.clone() {
            self.activate_license_key(app_id, key)
        } else {
            Box::pin(async move { current })
        }
    }

    fn start_trial<'a>(&'a self, _app_id: String) -> BoxFuture<'a, LicenseState> {
        Box::pin(async move { LicenseState::default() })
    }

    fn extend_trial_with_email<'a>(
        &'a self,
        _app_id: String,
        email: String,
    ) -> BoxFuture<'a, LicenseState> {
        Box::pin(async move {
            let mut st = LicenseState::default();
            st.user_email = Some(email);
            st.trial_extended = true;
            st.days_to_expire = 30;
            st.trial_status = Some(TrialStatus::RegisteredStarted);
            st
        })
    }

    fn reset_license<'a>(&'a self, _app_id: String) -> BoxFuture<'a, LicenseState> {
        Box::pin(async move { LicenseState::default() })
    }
}

// =============================================================================
// Local Demo Backend (Default for Standalone Review & Testing)
// =============================================================================

struct Pending2Fa {
    email: String,
    provider: AuthProvider,
}

/// Deterministic offline verifier demonstrating every AdGuard v8.1 login, 2FA, key, trial, and subscription state.
pub struct LocalDemoBackend {
    pending_2fa: RwLock<HashMap<String, Pending2Fa>>,
}

impl Default for LocalDemoBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalDemoBackend {
    pub fn new() -> Self {
        Self {
            pending_2fa: RwLock::new(HashMap::new()),
        }
    }

    fn make_active_license(
        email: Option<String>,
        key: String,
        license_type: LicenseType,
        active_devices: u32,
        max_devices: u32,
        days: i32,
        sub_state: Option<SubscriptionState>,
        message: &str,
    ) -> LicenseState {
        let now = now_ms();
        let exp = if license_type == LicenseType::Lifetime {
            None
        } else {
            Some(now + (days.max(0) as u64) * 24 * 60 * 60 * 1000)
        };
        let subscription = sub_state.map(|state| SubscriptionInfo {
            state,
            duration: "YEARLY".to_string(),
            next_bill_date_ms: exp,
        });
        LicenseState {
            status: LicenseStatus::Active,
            license_type,
            license_key: Some(key),
            user_email: email,
            trial_status: None,
            trial_extended: false,
            active_devices,
            max_devices,
            expiration_date_ms: exp,
            days_to_expire: days,
            subscription,
            last_verified_ms: now,
            backend_mode: "LocalDemo".to_string(),
            message: Some(message.to_string()),
        }
    }
}

impl LicenseBackend for LocalDemoBackend {
    fn backend_name(&self) -> &'static str {
        "LocalDemo"
    }

    fn start_oauth_login<'a>(
        &'a self,
        provider: AuthProvider,
        email: String,
        password: String,
    ) -> BoxFuture<'a, AuthResult> {
        let lower = email.trim().to_ascii_lowercase();
        let session_id = format!("demo-session-{}", now_ms());

        let result = if provider == AuthProvider::Email && (lower.is_empty() || !lower.contains('@') || password.is_empty()) {
            AuthResult {
                status: AuthSessionStatus::InvalidCredentials,
                session_id: None,
                email: Some(email),
                provider,
                message: Some("Enter a valid email address and password.".to_string()),
                license: None,
            }
        } else if lower.contains("blocked") {
            AuthResult {
                status: AuthSessionStatus::UserBlocked,
                session_id: None,
                email: Some(email),
                provider,
                message: Some("Account is temporarily blocked.".to_string()),
                license: None,
            }
        } else if lower.contains("nokey") {
            AuthResult {
                status: AuthSessionStatus::NoEligibleKeys,
                session_id: None,
                email: Some(email),
                provider,
                message: Some("No eligible AdGuard license keys found on this account.".to_string()),
                license: None,
            }
        } else if lower.contains("2fa") {
            self.pending_2fa.write().insert(
                session_id.clone(),
                Pending2Fa {
                    email: email.clone(),
                    provider,
                },
            );
            AuthResult {
                status: AuthSessionStatus::TwoFactorRequired,
                session_id: Some(session_id),
                email: Some(email),
                provider,
                message: Some("Enter your 6-digit Authenticator code (demo code: 123456).".to_string()),
                license: None,
            }
        } else {
            let final_email = if lower.is_empty() {
                format!("{:?}@demo.adguard.local", provider).to_ascii_lowercase()
            } else {
                email
            };
            let lic = Self::make_active_license(
                Some(final_email.clone()),
                "ADG-PRO-2026".to_string(),
                LicenseType::Personal,
                1,
                3,
                365,
                Some(SubscriptionState::Active),
                "Authenticated via Local Demo verifier",
            );
            AuthResult {
                status: AuthSessionStatus::Authenticated,
                session_id: Some(session_id),
                email: Some(final_email),
                provider,
                message: Some("Signed in successfully.".to_string()),
                license: Some(lic),
            }
        };

        Box::pin(async move { result })
    }

    fn submit_two_factor_code<'a>(
        &'a self,
        session_id: String,
        code: String,
    ) -> BoxFuture<'a, AuthResult> {
        let pending = self.pending_2fa.read().get(&session_id).map(|p| (p.email.clone(), p.provider));
        let res = match pending {
            Some((email, provider)) if code.trim() == "123456" => {
                self.pending_2fa.write().remove(&session_id);
                let lic = Self::make_active_license(
                    Some(email.clone()),
                    "ADG-PRO-2026".to_string(),
                    LicenseType::Personal,
                    1,
                    3,
                    365,
                    Some(SubscriptionState::Active),
                    "2FA verified via Local Demo verifier",
                );
                AuthResult {
                    status: AuthSessionStatus::Authenticated,
                    session_id: Some(session_id),
                    email: Some(email),
                    provider,
                    message: Some("Two-factor authentication succeeded.".to_string()),
                    license: Some(lic),
                }
            }
            Some((email, provider)) => AuthResult {
                status: AuthSessionStatus::InvalidTwoFactorCode,
                session_id: Some(session_id),
                email: Some(email),
                provider,
                message: Some("Invalid 2FA token (use 123456 in demo mode).".to_string()),
                license: None,
            },
            None => AuthResult {
                status: AuthSessionStatus::InvalidTwoFactorCode,
                session_id: None,
                email: None,
                provider: AuthProvider::Email,
                message: Some("2FA session expired. Please sign in again.".to_string()),
                license: None,
            },
        };
        Box::pin(async move { res })
    }

    fn activate_license_key<'a>(
        &'a self,
        _app_id: String,
        key: String,
    ) -> BoxFuture<'a, LicenseState> {
        let normalized = key.trim().to_ascii_uppercase();
        let now = now_ms();
        let state = match normalized.as_str() {
            "ADG-PRO-2026" => Self::make_active_license(
                None,
                normalized,
                LicenseType::Personal,
                1,
                3,
                365,
                Some(SubscriptionState::Active),
                "Personal license activated (demo key).",
            ),
            "ADG-FAM-LIFE" => Self::make_active_license(
                None,
                normalized,
                LicenseType::Family,
                2,
                9,
                36500,
                None,
                "Family Lifetime license activated (demo key).",
            ),
            "ADG-PAST-DUE" => Self::make_active_license(
                None,
                normalized,
                LicenseType::Personal,
                1,
                3,
                7,
                Some(SubscriptionState::PastDue),
                "Subscription payment is past due — please update billing.",
            ),
            "ADG-EXPIRED" => LicenseState {
                status: LicenseStatus::Expired,
                license_type: LicenseType::Personal,
                license_key: Some(normalized),
                user_email: None,
                trial_status: None,
                trial_extended: false,
                active_devices: 1,
                max_devices: 3,
                expiration_date_ms: Some(now.saturating_sub(24 * 60 * 60 * 1000)),
                days_to_expire: 0,
                subscription: Some(SubscriptionInfo {
                    state: SubscriptionState::Deleted,
                    duration: "YEARLY".to_string(),
                    next_bill_date_ms: None,
                }),
                last_verified_ms: now,
                backend_mode: "LocalDemo".to_string(),
                message: Some("The license key has expired. Please renew your license.".to_string()),
            },
            "ADG-MAXDEV" => LicenseState {
                status: LicenseStatus::AlreadyActivated,
                license_type: LicenseType::Personal,
                license_key: Some(normalized),
                user_email: None,
                trial_status: None,
                trial_extended: false,
                active_devices: 3,
                max_devices: 3,
                expiration_date_ms: Some(now + 180 * 24 * 60 * 60 * 1000),
                days_to_expire: 180,
                subscription: None,
                last_verified_ms: now,
                backend_mode: "LocalDemo".to_string(),
                message: Some("Maximum number of devices (3/3) reached for this license.".to_string()),
            },
            "ADG-BLOCKED" => LicenseState {
                status: LicenseStatus::Blocked,
                license_type: LicenseType::Standard,
                license_key: Some(normalized),
                user_email: None,
                trial_status: None,
                trial_extended: false,
                active_devices: 0,
                max_devices: 0,
                expiration_date_ms: None,
                days_to_expire: 0,
                subscription: None,
                last_verified_ms: now,
                backend_mode: "LocalDemo".to_string(),
                message: Some("This license key has been blocked by support.".to_string()),
            },
            _ => LicenseState {
                status: LicenseStatus::WrongKey,
                license_type: LicenseType::Standard,
                license_key: Some(normalized),
                user_email: None,
                trial_status: None,
                trial_extended: false,
                active_devices: 0,
                max_devices: 0,
                expiration_date_ms: None,
                days_to_expire: 0,
                subscription: None,
                last_verified_ms: now,
                backend_mode: "LocalDemo".to_string(),
                message: Some(
                    "License key not found. Demo keys: ADG-PRO-2026, ADG-FAM-LIFE, ADG-PAST-DUE, ADG-EXPIRED, ADG-MAXDEV, ADG-BLOCKED."
                        .to_string(),
                ),
            },
        };
        Box::pin(async move { state })
    }

    fn check_license_status<'a>(
        &'a self,
        _app_id: String,
        mut current: LicenseState,
    ) -> BoxFuture<'a, LicenseState> {
        current.last_verified_ms = now_ms();
        Box::pin(async move { current })
    }

    fn start_trial<'a>(&'a self, _app_id: String) -> BoxFuture<'a, LicenseState> {
        Box::pin(async move { LicenseState::default() })
    }

    fn extend_trial_with_email<'a>(
        &'a self,
        _app_id: String,
        email: String,
    ) -> BoxFuture<'a, LicenseState> {
        let now = now_ms();
        let thirty_days = 30u64 * 24 * 60 * 60 * 1000;
        let state = LicenseState {
            status: LicenseStatus::Trial,
            license_type: LicenseType::Standard,
            license_key: None,
            user_email: Some(email),
            trial_status: Some(TrialStatus::RegisteredStarted),
            trial_extended: true,
            active_devices: 1,
            max_devices: 1,
            expiration_date_ms: Some(now + thirty_days),
            days_to_expire: 30,
            subscription: None,
            last_verified_ms: now,
            backend_mode: "LocalDemo".to_string(),
            message: Some("Trial extended to 30 days via email registration.".to_string()),
        };
        Box::pin(async move { state })
    }

    fn reset_license<'a>(&'a self, _app_id: String) -> BoxFuture<'a, LicenseState> {
        Box::pin(async move { LicenseState::default() })
    }
}

// =============================================================================
// Persisted Service Wrapper
// =============================================================================

/// Manages persisted license state (`license.json`) and dispatches calls to the active `LicenseBackend`.
pub struct AuthLicenseService {
    license_path: PathBuf,
    app_id: String,
    backend: Arc<dyn LicenseBackend>,
    state: RwLock<LicenseState>,
}

impl AuthLicenseService {
    pub fn with_data_dir(data_dir: PathBuf, backend: Arc<dyn LicenseBackend>) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let license_path = data_dir.join("license.json");
        let app_id = format!("adguard-rust-win-{}", std::env::consts::ARCH);
        let state = fs::read_to_string(&license_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<LicenseState>(&raw).ok())
            .unwrap_or_else(LicenseState::default);

        let svc = Self {
            license_path,
            app_id,
            backend,
            state: RwLock::new(state),
        };
        svc.save();
        svc
    }

    pub fn demo(data_dir: PathBuf) -> Self {
        Self::with_data_dir(data_dir, Arc::new(LocalDemoBackend::new()))
    }

    pub fn get_state(&self) -> LicenseState {
        self.state.read().clone()
    }

    pub async fn start_login(
        &self,
        provider: AuthProvider,
        email: String,
        password: String,
    ) -> AuthResult {
        let res = self.backend.start_oauth_login(provider, email, password).await;
        if let Some(lic) = &res.license {
            *self.state.write() = lic.clone();
            self.save();
            info!("User authenticated via {:?}", provider);
        }
        res
    }

    pub async fn submit_two_factor(&self, session_id: String, code: String) -> AuthResult {
        let res = self.backend.submit_two_factor_code(session_id, code).await;
        if let Some(lic) = &res.license {
            *self.state.write() = lic.clone();
            self.save();
        }
        res
    }

    pub async fn activate_key(&self, key: String) -> LicenseState {
        let st = self.backend.activate_license_key(self.app_id.clone(), key).await;
        // Persist valid activations, keep error state visible for UI feedback.
        *self.state.write() = st.clone();
        if is_protection_allowed(&st) {
            self.save();
        }
        st
    }

    pub async fn refresh_status(&self) -> LicenseState {
        let current = self.get_state();
        let st = self.backend.check_license_status(self.app_id.clone(), current).await;
        *self.state.write() = st.clone();
        self.save();
        st
    }

    pub async fn extend_trial(&self, email: String) -> LicenseState {
        let st = self.backend.extend_trial_with_email(self.app_id.clone(), email).await;
        *self.state.write() = st.clone();
        self.save();
        st
    }

    pub async fn reset(&self) -> LicenseState {
        let st = self.backend.reset_license(self.app_id.clone()).await;
        *self.state.write() = st.clone();
        self.save();
        st
    }

    fn save(&self) {
        if let Ok(json) = serde_json::to_string_pretty(&*self.state.read()) {
            if let Err(e) = fs::write(&self.license_path, json) {
                warn!("Failed to save license.json: {}", e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn demo_login_and_2fa_workflow() {
        let backend = LocalDemoBackend::new();

        // Standard login succeeds immediately.
        let ok = backend
            .start_oauth_login(AuthProvider::Email, "alice@example.com".into(), "secret".into())
            .await;
        assert_eq!(ok.status, AuthSessionStatus::Authenticated);
        assert!(ok.license.is_some());

        // 2FA login prompts and rejects wrong code, then accepts 123456.
        let need_2fa = backend
            .start_oauth_login(AuthProvider::Email, "user+2fa@example.com".into(), "secret".into())
            .await;
        assert_eq!(need_2fa.status, AuthSessionStatus::TwoFactorRequired);
        let sid = need_2fa.session_id.unwrap();

        let bad = backend.submit_two_factor_code(sid.clone(), "000000".into()).await;
        assert_eq!(bad.status, AuthSessionStatus::InvalidTwoFactorCode);

        let good = backend.submit_two_factor_code(sid, "123456".into()).await;
        assert_eq!(good.status, AuthSessionStatus::Authenticated);

        // Blocked & no-key cases.
        let blocked = backend
            .start_oauth_login(AuthProvider::Email, "blocked@example.com".into(), "pw".into())
            .await;
        assert_eq!(blocked.status, AuthSessionStatus::UserBlocked);

        let nokey = backend
            .start_oauth_login(AuthProvider::Email, "nokey@example.com".into(), "pw".into())
            .await;
        assert_eq!(nokey.status, AuthSessionStatus::NoEligibleKeys);
    }

    #[tokio::test]
    async fn demo_license_keys_and_subscription_states() {
        let backend = LocalDemoBackend::new();

        let pro = backend.activate_license_key("app".into(), "ADG-PRO-2026".into()).await;
        assert_eq!(pro.status, LicenseStatus::Active);
        assert_eq!(pro.license_type, LicenseType::Personal);
        assert_eq!(pro.subscription.unwrap().state, SubscriptionState::Active);

        let life = backend.activate_license_key("app".into(), "ADG-FAM-LIFE".into()).await;
        assert_eq!(life.license_type, LicenseType::Family);
        assert_eq!(life.max_devices, 9);

        let past_due = backend.activate_license_key("app".into(), "ADG-PAST-DUE".into()).await;
        assert_eq!(past_due.subscription.unwrap().state, SubscriptionState::PastDue);

        let expired = backend.activate_license_key("app".into(), "ADG-EXPIRED".into()).await;
        assert_eq!(expired.status, LicenseStatus::Expired);
        assert!(!is_protection_allowed(&expired));

        let maxdev = backend.activate_license_key("app".into(), "ADG-MAXDEV".into()).await;
        assert_eq!(maxdev.status, LicenseStatus::AlreadyActivated);

        let blocked = backend.activate_license_key("app".into(), "ADG-BLOCKED".into()).await;
        assert_eq!(blocked.status, LicenseStatus::Blocked);
    }
}
