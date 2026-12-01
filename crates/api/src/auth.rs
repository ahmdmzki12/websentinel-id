use crate::error::{ApiError, ApiResult};
use crate::AppState;
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use axum::extract::FromRequestParts;
use axum::http::header::COOKIE;
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method};
use axum_extra::extract::cookie::{Cookie, SameSite};
use websentinel_core::{SessionUser, UserRole};

pub const SESSION_COOKIE_NAME: &str = "ws_session";
pub const SESSION_TTL_SECS: u64 = 12 * 3600;
pub const CSRF_HEADER: &str = "x-requested-with";

pub fn verify_password(plain: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(plain.as_bytes(), &parsed)
        .is_ok()
}

pub fn build_session_cookie(session_id: String, secure: bool) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, session_id))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .max_age(time::Duration::seconds(SESSION_TTL_SECS as i64))
        .build()
}

pub fn clear_session_cookie(secure: bool) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, ""))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .max_age(time::Duration::seconds(0))
        .build()
}

pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Authenticated user extractor enforcing Redis session cookie and CSRF header on mutating methods (FR-10.3).
#[derive(Debug, Clone)]
pub struct AuthUser(pub SessionUser);

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session_id = extract_session_cookie(&parts.headers)
            .ok_or_else(|| ApiError::unauthorized("Sesi login tidak ditemukan atau telah berakhir."))?;

        // CSRF guard on state-changing HTTP methods (requires custom X-Requested-With header)
        if !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS) {
            let has_csrf = parts
                .headers
                .get(CSRF_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            if !has_csrf {
                return Err(ApiError::forbidden(
                    "Header proteksi CSRF (X-Requested-With) wajib disertakan.",
                ));
            }
        }

        let user = state
            .broker
            .load_session(&session_id)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .ok_or_else(|| ApiError::unauthorized("Sesi login tidak valid atau kedaluwarsa."))?;

        Ok(AuthUser(user))
    }
}

pub fn require_reviewer(user: &SessionUser) -> ApiResult<()> {
    if user.role.can_review() {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "Peran Anda hanya memiliki akses baca (viewer).",
        ))
    }
}

pub fn require_admin(user: &SessionUser) -> ApiResult<()> {
    if user.role == UserRole::Admin {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "Aksi ini hanya tersedia untuk peran admin.",
        ))
    }
}
