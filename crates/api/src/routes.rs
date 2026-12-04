use crate::auth::{
    AuthUser, SESSION_TTL_SECS, build_session_cookie, clear_session_cookie, extract_session_cookie,
    require_admin, require_reviewer, verify_password,
};
use crate::error::{ApiError, ApiResult};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use axum_extra::extract::CookieJar;
use base64::Engine as _;
use chrono::Utc;
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::Infallible;
use std::time::Duration;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use websentinel_core::broker::{STREAM_FETCH, STREAM_RECHECK};
use websentinel_core::{
    AbuseTicketRecord, CloakingSummary, CtaLink, DomainHackathonForensics, DomainStatus,
    EntityKind, HackathonClaimsJson, HackathonScoreBreakdown, LexiconMatch, PaymentInstrument,
    QueueStats, Reason, ReportChannel, ReportStatus, ReviewDecision, SessionUser, SignalClass,
    SourceKind, ThreatCategory, UserRole, Verdict, mask_identifier,
};
use websentinel_db::models::*;
use websentinel_db::repo::{
    self, CostPoint, DashboardOverview, DomainFilter, ReportItemDetail, SourcePerfRow, TrendPoint,
};
use websentinel_extractors::{enrich_reasons_with_locations, extract_cta_links};
use websentinel_fetcher::browser::detect_image_mime;
use websentinel_reporting::hackathon::{
    ClusterMemberEvidence, DossierScreenshot, HackathonChecklistReport, HackathonDossierInput,
    HackathonPackage, build_hackathon_package, export_hackathon_dossier_pdf,
    validate_hackathon_checklist,
};
use websentinel_reporting::{
    ChannelTemplate, ReportBundle, build_default_summary, channel_template, export_csv,
    export_json, export_pdf, format_wib, render_copy_block, validate_channel_payload,
};

// ----- Request / Response DTOs -----

#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LoginResponse {
    pub user: SessionUser,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct DomainListQuery {
    pub status: Option<DomainStatus>,
    pub category: Option<ThreatCategory>,
    pub verdict: Option<Verdict>,
    pub min_score: Option<i16>,
    pub q: Option<String>,
    pub source_id: Option<i64>,
    pub cluster_id: Option<i64>,
    pub cloaked: Option<bool>,
    pub institutional: Option<bool>,
    pub cursor: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PaginatedDomains {
    pub items: Vec<DomainRow>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DomainDetailResponse {
    pub domain: DomainRow,
    pub latest_analysis: Option<AnalysisRow>,
    pub latest_snapshot: Option<SnapshotRow>,
    pub intel: Option<DomainIntelRow>,
    pub entities: Vec<EntityRow>,
    pub reviews: Vec<ReviewRow>,
    pub liveness_checks: Vec<LivenessCheckRow>,
    pub latest_url: Option<UrlRow>,
    pub cta_links: Vec<CtaLink>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ReviewQueueQuery {
    pub category: Option<ThreatCategory>,
    pub min_score: Option<i16>,
    pub cursor: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SubmitReviewRequest {
    pub decision: ReviewDecision,
    pub corrected_category: Option<ThreatCategory>,
    pub notes: Option<String>,
    #[serde(default)]
    pub add_to_allowlist: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SubmitReviewResponse {
    pub domain: DomainRow,
    pub review_id: i64,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct EntityListQuery {
    pub kind: Option<EntityKind>,
    pub min_domains: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct PaginationQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ClusterGraphEdge {
    pub domain_id: i64,
    pub entity_id: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ClusterDetailResponse {
    pub summary: ClusterSummaryRow,
    pub domains: Vec<DomainRow>,
    pub entities: Vec<EntityRow>,
    pub edges: Vec<ClusterGraphEdge>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateReportRequest {
    pub domain_ids: Vec<i64>,
    pub channel: ReportChannel,
    pub title: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchReportRequest {
    pub title: Option<String>,
    pub summary: Option<String>,
    pub payload: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct TransitionReportRequest {
    pub to_status: ReportStatus,
    pub external_ref: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReportDetailResponse {
    pub report: ReportRow,
    pub items: Vec<ReportItemDetail>,
    pub entities: Vec<EntityRow>,
    pub events: Vec<ReportEventRow>,
    pub template: ChannelTemplate,
    pub missing_required_fields: Vec<String>,
    pub copy_block: String,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ExportQuery {
    pub format: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateSourceRequest {
    pub name: String,
    pub kind: SourceKind,
    #[serde(default = "default_json_obj")]
    pub config: serde_json::Value,
    pub interval_secs: i32,
    #[serde(default = "default_trust")]
    pub trust_level: i16,
    #[serde(default = "default_true")]
    pub is_enabled: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchSourceRequest {
    pub config: Option<serde_json::Value>,
    pub interval_secs: Option<i32>,
    pub trust_level: Option<i16>,
    pub is_enabled: Option<bool>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateAllowlistRequest {
    pub pattern: String,
    pub match_kind: String,
    pub reason: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateUserRequest {
    pub email: String,
    pub display_name: String,
    pub password: String,
    #[serde(default)]
    pub role: Option<UserRole>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AddReportItemRequest {
    pub domain_id: i64,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchUserRequest {
    pub display_name: Option<String>,
    pub role: Option<UserRole>,
    pub is_active: Option<bool>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateLexiconRequest {
    pub term: String,
    pub match_kind: LexiconMatch,
    pub tier: i16,
    pub category: ThreatCategory,
    pub applies_to: Vec<String>,
    #[serde(default = "default_true")]
    pub is_active: bool,
    pub note: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchLexiconRequest {
    pub tier: Option<i16>,
    pub is_active: Option<bool>,
    pub note: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ImportLexiconRequest {
    pub yaml: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ManualSubmissionRequest {
    pub url: String,
    pub notes: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ManualSubmissionResponse {
    pub domain_id: i64,
    pub is_new_domain: bool,
    pub message: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AdminQueuesResponse {
    pub queues: QueueStats,
    pub dead_letters: Vec<DeadLetterRow>,
    pub llm_configured: bool,
    pub llm_model: String,
    pub llm_daily_budget_usd: f64,
    pub llm_spent_today_usd: f64,
    pub replay_mode: bool,
}

fn default_json_obj() -> serde_json::Value {
    serde_json::json!({})
}
fn default_trust() -> i16 {
    1
}
fn default_true() -> bool {
    true
}

fn mask_entities_if_viewer(role: UserRole, entities: Vec<EntityRow>) -> Vec<EntityRow> {
    if role != UserRole::Viewer {
        return entities;
    }
    entities
        .into_iter()
        .map(|mut e| {
            if e.kind.is_sensitive_for_viewer() {
                e.value = mask_identifier(&e.value);
            }
            e
        })
        .collect()
}

// ----- Health & Readiness -----

pub async fn healthz() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok", "service": "websentinel-api" }))
}

pub async fn readyz(State(state): State<AppState>) -> ApiResult<impl IntoResponse> {
    sqlx::query("SELECT 1")
        .execute(&state.pool)
        .await
        .map_err(|e| ApiError::internal(format!("database not ready: {e}")))?;
    state
        .broker
        .ping()
        .await
        .map_err(|e| ApiError::internal(format!("redis broker not ready: {e}")))?;
    Ok(Json(serde_json::json!({ "status": "ready" })))
}

// ----- Auth -----

#[utoipa::path(
    post,
    path = "/api/auth/login",
    request_body = LoginRequest,
    responses((status = 200, body = LoginResponse), (status = 401), (status = 429))
)]
pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<LoginRequest>,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    let client_ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim())
        .unwrap_or("local");

    // Rate limit: 5 attempts / 15 minutes per IP (FR-10.3)
    let rl_key = format!("rl:login:{client_ip}");
    let attempts = state.broker.incr_with_ttl(&rl_key, 900).await?;
    if attempts > 5 {
        return Err(ApiError::too_many_requests(
            "Terlalu banyak percobaan login gagal. Coba lagi dalam 15 menit.",
        ));
    }

    let user = repo::find_user_by_email(&state.pool, req.email.trim())
        .await?
        .ok_or_else(|| ApiError::unauthorized("Email atau kata sandi salah."))?;

    if !user.is_active {
        return Err(ApiError::forbidden("Akun pengguna dinonaktifkan."));
    }

    if !verify_password(&req.password, &user.password_hash) {
        return Err(ApiError::unauthorized("Email atau kata sandi salah."));
    }

    let _ = state.broker.del_key(&rl_key).await;
    let _ = repo::touch_user_login(&state.pool, user.id).await;

    let session_user = SessionUser {
        id: user.id,
        email: user.email,
        display_name: user.display_name,
        role: user.role,
    };
    let session_id = Uuid::new_v4().to_string();
    state
        .broker
        .save_session(&session_id, &session_user, SESSION_TTL_SECS)
        .await?;

    let cookie = build_session_cookie(session_id, state.cfg.cookie_secure);
    Ok((jar.add(cookie), Json(LoginResponse { user: session_user })))
}

#[utoipa::path(post, path = "/api/auth/logout", responses((status = 200)))]
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
) -> ApiResult<(CookieJar, Json<serde_json::Value>)> {
    if let Some(sid) = extract_session_cookie(&headers) {
        let _ = state.broker.delete_session(&sid).await;
    }
    let cookie = clear_session_cookie(state.cfg.cookie_secure);
    Ok((jar.add(cookie), Json(serde_json::json!({ "ok": true }))))
}

#[utoipa::path(get, path = "/api/auth/me", responses((status = 200, body = SessionUser)))]
pub async fn me(AuthUser(user): AuthUser) -> Json<SessionUser> {
    Json(user)
}

// ----- Domains -----

#[utoipa::path(
    get,
    path = "/api/domains",
    params(DomainListQuery),
    responses((status = 200, body = PaginatedDomains))
)]
pub async fn list_domains(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
    Query(q): Query<DomainListQuery>,
) -> ApiResult<Json<PaginatedDomains>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 100);
    let items = repo::list_domains(
        &state.pool,
        &DomainFilter {
            status: q.status,
            category: q.category,
            verdict: q.verdict,
            min_score: q.min_score,
            q: q.q,
            source_id: q.source_id,
            cluster_id: q.cluster_id,
            cloaked: q.cloaked,
            institutional: q.institutional,
            cursor_id: q.cursor,
            limit,
        },
    )
    .await?;
    let next_cursor = if items.len() as i64 == limit {
        items.last().map(|d| d.id.to_string())
    } else {
        None
    };
    Ok(Json(PaginatedDomains { items, next_cursor }))
}

#[utoipa::path(
    get,
    path = "/api/domains/{id}",
    params(("id" = i64, Path, description = "Domain ID")),
    responses((status = 200, body = DomainDetailResponse), (status = 404))
)]
pub async fn get_domain_detail(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<DomainDetailResponse>> {
    let domain = repo::get_domain(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Domain tidak ditemukan."))?;

    let mut latest_analysis = match domain.latest_analysis_id {
        Some(aid) => repo::get_analysis(&state.pool, aid).await?,
        None => None,
    };
    let latest_snapshot = match domain.latest_snapshot_id {
        Some(sid) => repo::get_snapshot(&state.pool, sid).await?,
        None => None,
    };
    let intel = repo::get_domain_intel(&state.pool, id).await?;
    let entities = mask_entities_if_viewer(user.role, repo::list_domain_entities(&state.pool, id).await?);
    let reviews = repo::list_domain_reviews(&state.pool, id).await?;
    let liveness_checks = repo::list_domain_liveness_checks(&state.pool, id).await?;
    let latest_url = repo::get_latest_url_for_domain(&state.pool, id).await?;

    let raw_html = if let Some(key) = latest_snapshot.as_ref().and_then(|s| s.html_object_key.as_deref()) {
        state
            .evidence
            .read_bytes(key)
            .await
            .ok()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };

    let cta_links = if !raw_html.is_empty() {
        let page_url = latest_snapshot
            .as_ref()
            .and_then(|s| s.final_url.as_deref().or(Some(s.requested_url.as_str())));
        extract_cta_links(&raw_html, page_url, &domain.site_key)
    } else {
        Vec::new()
    };

    if let Some(ref mut analysis) = latest_analysis {
        if let Ok(mut parsed_reasons) = serde_json::from_value::<Vec<Reason>>(analysis.reasons.clone()) {
            let text_content = latest_snapshot
                .as_ref()
                .and_then(|s| s.text_content.as_deref())
                .unwrap_or("");
            enrich_reasons_with_locations(&mut parsed_reasons, &raw_html, text_content);
            if let Ok(val) = serde_json::to_value(&parsed_reasons) {
                analysis.reasons = val;
            }
        }
    }

    Ok(Json(DomainDetailResponse {
        domain,
        latest_analysis,
        latest_snapshot,
        intel,
        entities,
        reviews,
        liveness_checks,
        latest_url,
        cta_links,
    }))
}

#[utoipa::path(
    get,
    path = "/api/domains/{id}/snapshots",
    params(("id" = i64, Path, description = "Domain ID")),
    responses((status = 200, body = Vec<SnapshotRow>))
)]
pub async fn list_domain_snapshots(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<SnapshotRow>>> {
    let rows = repo::list_domain_snapshots(&state.pool, id).await?;
    Ok(Json(rows))
}

pub async fn get_snapshot_screenshot(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
    Path(snapshot_id): Path<i64>,
) -> ApiResult<Response> {
    let snap = repo::get_snapshot(&state.pool, snapshot_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Snapshot tidak ditemukan."))?;
    let key = snap
        .screenshot_object_key
        .ok_or_else(|| ApiError::not_found("Snapshot tidak memiliki screenshot (hanya fetch HTTP)."))?;
    let bytes = state
        .evidence
        .read_bytes(&key)
        .await
        .map_err(|_| ApiError::not_found("Berkas screenshot tidak tersedia di penyimpanan bukti."))?;

    let mime = detect_image_mime(&bytes);
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static(mime))],
        bytes,
    )
        .into_response())
}

pub async fn get_snapshot_html(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
    Path(snapshot_id): Path<i64>,
) -> ApiResult<Response> {
    let snap = repo::get_snapshot(&state.pool, snapshot_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Snapshot tidak ditemukan."))?;
    let key = snap
        .html_object_key
        .ok_or_else(|| ApiError::not_found("Snapshot tidak memiliki berkas HTML mentah."))?;
    let bytes = state
        .evidence
        .read_bytes(&key)
        .await
        .map_err(|_| ApiError::not_found("Berkas HTML mentah tidak tersedia di penyimpanan bukti."))?;

    let sha_hdr = snap.html_sha256_hex.unwrap_or_default();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("inline; filename=\"snapshot-{snapshot_id}.html\"")).unwrap(),
    );
    if !sha_hdr.is_empty() {
        if let Ok(hv) = HeaderValue::from_str(&sha_hdr) {
            headers.insert("x-evidence-sha256", hv);
        }
    }

    Ok((StatusCode::OK, headers, bytes).into_response())
}

#[utoipa::path(
    post,
    path = "/api/domains/{id}/screenshot",
    params(("id" = i64, Path, description = "Domain ID")),
    responses((status = 200, body = SnapshotRow))
)]
pub async fn trigger_domain_screenshot(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<SnapshotRow>> {
    require_reviewer(&user)?;
    let snap = state
        .pipeline
        .capture_domain_screenshot_now(id)
        .await
        .map_err(|e| ApiError::conflict(format!("Gagal mengambil screenshot: {e}")))?;

    repo::write_audit(
        &state.pool,
        Some(user.id),
        "domain.screenshot_captured",
        "domain",
        Some(id),
        serde_json::json!({
            "snapshot_id": snap.id,
            "screenshot_sha256": snap.screenshot_sha256_hex,
        }),
    )
    .await?;

    Ok(Json(snap))
}

#[utoipa::path(
    post,
    path = "/api/domains/{id}/recheck",
    params(("id" = i64, Path, description = "Domain ID")),
    responses((status = 202))
)]
pub async fn trigger_domain_recheck(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<impl IntoResponse> {
    require_reviewer(&user)?;
    let domain = repo::get_domain(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Domain tidak ditemukan."))?;
    state
        .broker
        .enqueue_job(STREAM_RECHECK, domain.id, None, None, 1)
        .await?;
    repo::write_audit(
        &state.pool,
        Some(user.id),
        "domain.recheck_triggered",
        "domain",
        Some(id),
        serde_json::json!({ "site_key": domain.site_key }),
    )
    .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "queued": true, "domain_id": id })),
    ))
}

#[utoipa::path(
    post,
    path = "/api/domains/{id}/cloaking-probe",
    params(("id" = i64, Path, description = "Domain ID")),
    responses((status = 200, body = CloakingSummary))
)]
pub async fn trigger_domain_cloaking_probe(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<CloakingSummary>> {
    require_reviewer(&user)?;
    let summary = state
        .pipeline
        .probe_cloaking_for_domain(id)
        .await
        .map_err(|e| ApiError::conflict(format!("Gagal menjalankan uji cloaking: {e}")))?;

    repo::write_audit(
        &state.pool,
        Some(user.id),
        "domain.cloaking_probed",
        "domain",
        Some(id),
        serde_json::json!({
            "is_cloaked": summary.is_cloaked,
            "trigger_reasons": summary.trigger_reasons,
            "desktop_score": summary.desktop_score,
            "mobile_score": summary.mobile_score,
        }),
    )
    .await?;

    Ok(Json(summary))
}

// ----- Review Queue (F5) -----

#[utoipa::path(
    get,
    path = "/api/review-queue",
    params(ReviewQueueQuery),
    responses((status = 200, body = PaginatedDomains))
)]
pub async fn get_review_queue(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
    Query(q): Query<ReviewQueueQuery>,
) -> ApiResult<Json<PaginatedDomains>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 100);
    let cursor = q.cursor.as_deref().and_then(|raw| {
        let mut parts = raw.split(':');
        let prio = parts.next()?.parse::<i32>().ok()?;
        let id = parts.next()?.parse::<i64>().ok()?;
        Some((prio, id))
    });
    let items = repo::list_review_queue(&state.pool, q.category, q.min_score, cursor, limit).await?;
    let next_cursor = if items.len() as i64 == limit {
        items
            .last()
            .map(|d| format!("{}:{}", d.review_priority, d.id))
    } else {
        None
    };
    Ok(Json(PaginatedDomains { items, next_cursor }))
}

#[utoipa::path(
    post,
    path = "/api/domains/{id}/reviews",
    params(("id" = i64, Path, description = "Domain ID")),
    request_body = SubmitReviewRequest,
    responses((status = 200, body = SubmitReviewResponse))
)]
pub async fn submit_review(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<SubmitReviewRequest>,
) -> ApiResult<Json<SubmitReviewResponse>> {
    require_reviewer(&user)?;
    let (domain, review_id) = repo::submit_review(
        &state.pool,
        id,
        user.id,
        req.decision,
        req.corrected_category,
        req.notes.as_deref(),
        req.add_to_allowlist,
    )
    .await
    .map_err(|e| ApiError::conflict(e.to_string()))?;

    if req.decision == ReviewDecision::NeedInfo {
        let url_id = repo::get_latest_url_for_domain(&state.pool, id)
            .await?
            .map(|u| u.id);
        state
            .broker
            .enqueue_job(STREAM_FETCH, id, url_id, None, 1)
            .await?;
    }

    let ev = repo::record_system_event(
        &state.pool,
        "domain.status_changed",
        Some(domain.id),
        Some(&domain.site_key),
        Some(&format!("{:?}", domain.status).to_lowercase()),
        domain.verdict.map(|v| v.label_id()),
        domain.risk_score,
        &format!(
            "{} ditinjau oleh {} ({:?})",
            domain.site_key, user.display_name, req.decision
        ),
    )
    .await?;
    let _ = state.broker.publish_finding(&ev).await;

    Ok(Json(SubmitReviewResponse { domain, review_id }))
}

#[utoipa::path(
    post,
    path = "/api/clusters/{id}/bulk-review",
    params(("id" = i64, Path, description = "Cluster ID")),
    request_body = SubmitReviewRequest,
    responses((status = 200))
)]
pub async fn bulk_review_cluster(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(cluster_id): Path<i64>,
    Json(req): Json<SubmitReviewRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    require_reviewer(&user)?;
    let (_, domains, _, _) = repo::get_cluster_detail(&state.pool, cluster_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Klaster tidak ditemukan."))?;

    let mut updated = 0usize;
    for d in domains {
        if d.status == DomainStatus::PendingReview && d.latest_analysis_id.is_some() {
            if repo::submit_review(
                &state.pool,
                d.id,
                user.id,
                req.decision,
                req.corrected_category,
                req.notes.as_deref(),
                req.add_to_allowlist,
            )
            .await
            .is_ok()
            {
                updated += 1;
            }
        }
    }

    Ok(Json(serde_json::json!({
        "cluster_id": cluster_id,
        "reviewed_count": updated
    })))
}

// ----- Clusters & Entities (F8) -----

#[utoipa::path(get, path = "/api/clusters", params(PaginationQuery), responses((status = 200, body = Vec<ClusterSummaryRow>)))]
pub async fn list_clusters(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
    Query(q): Query<PaginationQuery>,
) -> ApiResult<Json<Vec<ClusterSummaryRow>>> {
    let rows = repo::list_clusters(&state.pool, q.limit.unwrap_or(50), q.offset.unwrap_or(0)).await?;
    Ok(Json(rows))
}

#[utoipa::path(
    get,
    path = "/api/clusters/{id}",
    params(("id" = i64, Path, description = "Cluster ID")),
    responses((status = 200, body = ClusterDetailResponse), (status = 404))
)]
pub async fn get_cluster_detail(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<ClusterDetailResponse>> {
    let (summary, domains, entities, edges) = repo::get_cluster_detail(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Klaster tidak ditemukan."))?;
    Ok(Json(ClusterDetailResponse {
        summary,
        domains,
        entities: mask_entities_if_viewer(user.role, entities),
        edges: edges
            .into_iter()
            .map(|(domain_id, entity_id)| ClusterGraphEdge { domain_id, entity_id })
            .collect(),
    }))
}

#[utoipa::path(get, path = "/api/entities", params(EntityListQuery), responses((status = 200, body = Vec<EntityRow>)))]
pub async fn list_entities(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Query(q): Query<EntityListQuery>,
) -> ApiResult<Json<Vec<EntityRow>>> {
    let rows = repo::list_entities(
        &state.pool,
        q.kind,
        q.min_domains.unwrap_or(1),
        q.limit.unwrap_or(50),
    )
    .await?;
    Ok(Json(mask_entities_if_viewer(user.role, rows)))
}

// ----- Reports (F6) -----

pub async fn list_report_channels(AuthUser(_user): AuthUser) -> Json<Vec<ChannelTemplate>> {
    Json(vec![
        channel_template(ReportChannel::AduankontenWeb),
        channel_template(ReportChannel::AduankontenWa),
        channel_template(ReportChannel::StopJudolWa),
        channel_template(ReportChannel::Aduannomor),
        channel_template(ReportChannel::SatgasPasti),
        channel_template(ReportChannel::CsirtNotice),
        channel_template(ReportChannel::Other),
    ])
}

#[utoipa::path(
    post,
    path = "/api/reports",
    request_body = CreateReportRequest,
    responses((status = 201, body = ReportRow))
)]
pub async fn create_report(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateReportRequest>,
) -> ApiResult<(StatusCode, Json<ReportRow>)> {
    require_reviewer(&user)?;
    if req.domain_ids.is_empty() || req.domain_ids.len() > 50 {
        return Err(ApiError::bad_request(
            "Pilih antara 1 hingga 50 domain terkonfirmasi untuk membuat laporan.",
        ));
    }

    let mut item_tuples = Vec::new();
    let mut all_entities = Vec::new();
    let mut first_target_url: Option<String> = None;
    for did in &req.domain_ids {
        let dom = repo::get_domain(&state.pool, *did)
            .await?
            .ok_or_else(|| ApiError::not_found(format!("Domain {did} tidak ditemukan.")))?;
        if !matches!(dom.status, DomainStatus::Confirmed | DomainStatus::Reported) {
            return Err(ApiError::bad_request(format!(
                "Domain {} belum berstatus confirmed (status saat ini: {:?}).",
                dom.site_key, dom.status
            )));
        }
        let snap_id = dom.latest_snapshot_id.ok_or_else(|| {
            ApiError::bad_request(format!("Domain {} tidak memiliki snapshot bukti.", dom.site_key))
        })?;
        let analysis_id = dom.latest_analysis_id.ok_or_else(|| {
            ApiError::bad_request(format!("Domain {} belum memiliki analisis.", dom.site_key))
        })?;
        let latest_url_row = repo::get_latest_url_for_domain(&state.pool, *did).await?;
        let url_id = latest_url_row.as_ref().map(|u| u.id);
        if first_target_url.is_none() {
            first_target_url = latest_url_row
                .map(|u| u.url)
                .or_else(|| Some(format!("https://{}/", dom.site_key)));
        }
        item_tuples.push((*did, url_id, snap_id, analysis_id));
        if let Ok(ents) = repo::list_domain_entities(&state.pool, *did).await {
            all_entities.extend(ents);
        }
    }

    let title = req.title.unwrap_or_else(|| {
        if req.channel == ReportChannel::CsirtNotice {
            format!(
                "Notifikasi Insiden CSIRT — {} URL Terindikasi Injeksi Subpath",
                item_tuples.len()
            )
        } else {
            format!(
                "Laporan {} Situs Diduga Ilegal ({})",
                item_tuples.len(),
                req.channel.display_name()
            )
        }
    });
    let default_payload = if req.channel == ReportChannel::CsirtNotice {
        serde_json::json!({
            "pelapor_nama": user.display_name,
            "kontak_csirt_tujuan": "bantuan70@bssn.go.id",
            "subpath_terinfeksi": first_target_url.unwrap_or_default(),
            "rekomendasi_mitigasi": "Mohon tidak memblokir root domain institusi. Bersihkan subpath terinjeksi, audit CMS/plugin/.htaccess, rotasi kredensial, dan ajukan re-crawl Google Search Console."
        })
    } else {
        serde_json::json!({
            "pelapor_nama": user.display_name,
            "pelapor_email": user.email,
            "kategori_aduan": "Perjudian / Konten Ilegal",
            "kanal_temuan": "Situs Web"
        })
    };
    let initial_summary = format!(
        "Draft laporan ini mencakup {} situs web publik yang diduga melanggar hukum berdasarkan verifikasi analis manusia dan bukti pasif ber-hash SHA-256.",
        item_tuples.len()
    );

    let mut report = repo::create_report(
        &state.pool,
        &title,
        req.channel,
        &initial_summary,
        default_payload,
        user.id,
        &item_tuples,
    )
    .await?;

    // Upgrade draft summary with actual item details
    let items_detail = repo::list_report_items_detail(&state.pool, report.id).await?;
    let better_summary = build_default_summary(&items_detail, &all_entities);
    if let Some(updated) =
        repo::update_report_draft(&state.pool, report.id, user.id, None, Some(&better_summary), None)
            .await?
    {
        report = updated;
    }

    Ok((StatusCode::CREATED, Json(report)))
}

#[utoipa::path(
    post,
    path = "/api/reports/{id}/items",
    params(("id" = i64, Path, description = "Report ID")),
    request_body = AddReportItemRequest,
    responses((status = 200, body = ReportRow))
)]
pub async fn add_report_item(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(report_id): Path<i64>,
    Json(req): Json<AddReportItemRequest>,
) -> ApiResult<Json<ReportRow>> {
    require_reviewer(&user)?;
    let dom = repo::get_domain(&state.pool, req.domain_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Domain tidak ditemukan."))?;
    if !matches!(dom.status, DomainStatus::Confirmed | DomainStatus::Reported) {
        return Err(ApiError::bad_request(format!(
            "Domain {} harus di-ACC / dikonfirmasi terlebih dahulu sebelum dimasukkan ke laporan.",
            dom.site_key
        )));
    }
    let snap_id = dom
        .latest_snapshot_id
        .ok_or_else(|| ApiError::bad_request("Domain belum memiliki snapshot bukti."))?;
    let analysis_id = dom
        .latest_analysis_id
        .ok_or_else(|| ApiError::bad_request("Domain belum memiliki hasil analisis."))?;
    let url_id = repo::get_latest_url_for_domain(&state.pool, dom.id)
        .await?
        .map(|u| u.id);

    let mut report = repo::add_report_item(
        &state.pool,
        report_id,
        dom.id,
        url_id,
        snap_id,
        analysis_id,
        user.id,
    )
    .await
    .map_err(|e| ApiError::conflict(e.to_string()))?;

    let items_detail = repo::list_report_items_detail(&state.pool, report.id).await?;
    let mut entities_map = std::collections::HashMap::new();
    for item in &items_detail {
        if let Ok(ents) = repo::list_domain_entities(&state.pool, item.domain_id).await {
            for ent in ents {
                entities_map.entry(ent.id).or_insert(ent);
            }
        }
    }
    let entities: Vec<EntityRow> = entities_map.into_values().collect();
    let refreshed_summary = build_default_summary(&items_detail, &entities);
    if let Some(updated) = repo::update_report_draft(
        &state.pool,
        report.id,
        user.id,
        None,
        Some(&refreshed_summary),
        None,
    )
    .await?
    {
        report = updated;
    }

    Ok(Json(report))
}

#[utoipa::path(get, path = "/api/reports", responses((status = 200, body = Vec<ReportRow>)))]
pub async fn list_reports(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<ReportRow>>> {
    Ok(Json(repo::list_reports(&state.pool).await?))
}

#[utoipa::path(
    get,
    path = "/api/reports/{id}",
    params(("id" = i64, Path, description = "Report ID")),
    responses((status = 200, body = ReportDetailResponse), (status = 404))
)]
pub async fn get_report_detail(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<ReportDetailResponse>> {
    let bundle = load_report_bundle(&state, id, user.role).await?;
    let events = repo::list_report_events(&state.pool, id).await?;
    let template = channel_template(bundle.report.channel);
    let missing = validate_channel_payload(bundle.report.channel, &bundle.report.payload);
    let copy_block = render_copy_block(&bundle);

    Ok(Json(ReportDetailResponse {
        report: bundle.report,
        items: bundle.items,
        entities: bundle.entities,
        events,
        template,
        missing_required_fields: missing,
        copy_block,
    }))
}

#[utoipa::path(
    patch,
    path = "/api/reports/{id}",
    params(("id" = i64, Path, description = "Report ID")),
    request_body = PatchReportRequest,
    responses((status = 200, body = ReportRow))
)]
pub async fn patch_report(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<PatchReportRequest>,
) -> ApiResult<Json<ReportRow>> {
    require_reviewer(&user)?;
    let updated = repo::update_report_draft(
        &state.pool,
        id,
        user.id,
        req.title.as_deref(),
        req.summary.as_deref(),
        req.payload,
    )
    .await
    .map_err(|e| ApiError::conflict(e.to_string()))?
    .ok_or_else(|| ApiError::not_found("Laporan tidak ditemukan."))?;
    Ok(Json(updated))
}

#[utoipa::path(
    post,
    path = "/api/reports/{id}/transition",
    params(("id" = i64, Path, description = "Report ID")),
    request_body = TransitionReportRequest,
    responses((status = 200, body = ReportRow))
)]
pub async fn transition_report(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<TransitionReportRequest>,
) -> ApiResult<Json<ReportRow>> {
    require_reviewer(&user)?;
    let existing = repo::get_report(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Laporan tidak ditemukan."))?;

    // FR-6.3: cannot enter `ready` if required channel fields are empty
    if req.to_status == ReportStatus::Ready {
        let missing = validate_channel_payload(existing.channel, &existing.payload);
        if !missing.is_empty() {
            return Err(ApiError::bad_request(format!(
                "Field wajib kanal belum lengkap: {}",
                missing.join(", ")
            )));
        }
    }

    let updated = repo::transition_report_status(
        &state.pool,
        id,
        req.to_status,
        user.id,
        req.external_ref.as_deref(),
        req.note.as_deref(),
    )
    .await
    .map_err(|e| ApiError::conflict(e.to_string()))?;

    let ev = repo::record_system_event(
        &state.pool,
        "report.status_changed",
        None,
        None,
        Some(&format!("{:?}", updated.status).to_lowercase()),
        None,
        None,
        &format!(
            "Laporan {} berpindah ke status {:?} oleh {}",
            updated.report_no, updated.status, user.display_name
        ),
    )
    .await?;
    let _ = state.broker.publish_finding(&ev).await;

    Ok(Json(updated))
}

#[utoipa::path(
    get,
    path = "/api/reports/{id}/export",
    params(("id" = i64, Path, description = "Report ID"), ExportQuery),
    responses((status = 200))
)]
pub async fn export_report(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<ExportQuery>,
) -> ApiResult<Response> {
    let bundle = load_report_bundle(&state, id, user.role).await?;
    let fmt = q.format.as_deref().unwrap_or("pdf").to_ascii_lowercase();
    let filename_base = bundle.report.report_no.clone();

    match fmt.as_str() {
        "json" => {
            let bytes = export_json(&bundle)?;
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_str(&format!(
                            "attachment; filename=\"{filename_base}-websentinel.json\""
                        ))
                        .unwrap(),
                    ),
                ],
                bytes,
            )
                .into_response())
        }
        "claims" => {
            let first_item = bundle.items.first().ok_or_else(|| {
                ApiError::bad_request("Laporan tidak memiliki item domain untuk dibuatkan claims.json.")
            })?;
            let (input, _) = load_hackathon_input(&state, first_item.domain_id, user.role).await?;
            let pkg = build_hackathon_package(&input);
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_str(&format!(
                            "attachment; filename=\"{filename_base}-claims.json\""
                        ))
                        .unwrap(),
                    ),
                ],
                pkg.claims_json_pretty.into_bytes(),
            )
                .into_response())
        }
        "csv" => {
            let bytes = export_csv(&bundle)?;
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, HeaderValue::from_static("text/csv; charset=utf-8")),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_str(&format!(
                            "attachment; filename=\"{filename_base}.csv\""
                        ))
                        .unwrap(),
                    ),
                ],
                bytes,
            )
                .into_response())
        }
        "pdf" => {
            let bytes = export_pdf(&bundle, state.cfg.chromium_bin.as_deref()).await?;
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, HeaderValue::from_static("application/pdf")),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_str(&format!(
                            "attachment; filename=\"{filename_base}.pdf\""
                        ))
                        .unwrap(),
                    ),
                ],
                bytes,
            )
                .into_response())
        }
        _ => Err(ApiError::bad_request("Format ekspor harus pdf, json, atau csv.")),
    }
}

async fn load_report_bundle(state: &AppState, report_id: i64, role: UserRole) -> ApiResult<ReportBundle> {
    let report = repo::get_report(&state.pool, report_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Laporan tidak ditemukan."))?;
    let items = repo::list_report_items_detail(&state.pool, report_id).await?;
    let mut entities_map = std::collections::HashMap::new();
    for item in &items {
        for ent in repo::list_domain_entities(&state.pool, item.domain_id).await? {
            entities_map.entry(ent.id).or_insert(ent);
        }
    }
    let mut entities: Vec<EntityRow> = entities_map.into_values().collect();
    entities.sort_by(|a, b| b.strength.cmp(&a.strength).then(b.domain_count.cmp(&a.domain_count)));
    let entities = mask_entities_if_viewer(role, entities);

    let mut screenshots = HashMap::new();
    for item in &items {
        if let Some(key) = item.screenshot_object_key.as_deref() {
            if let Ok(bytes) = state.evidence.read_bytes(key).await {
                let mime = detect_image_mime(&bytes);
                let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                screenshots.insert(item.snapshot_id, format!("data:{mime};base64,{b64}"));
            }
        }
    }

    Ok(ReportBundle {
        report,
        items,
        entities,
        generated_at_wib: format_wib(Utc::now()),
        methodology_note: "Pengumpulan bukti dilakukan secara pasif melalui permintaan HTTP GET terhadap halaman publik tanpa autentikasi, tanpa pengisian formulir, dan tanpa pemindaian kerentanan. Keputusan klasifikasi akhir berada di tangan analis manusia dan otoritas berwenang.".into(),
        screenshots,
    })
}

// ----- Stats with 30s Redis Cache (F7) -----

#[utoipa::path(get, path = "/api/stats/overview", responses((status = 200, body = DashboardOverview)))]
pub async fn stats_overview(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<DashboardOverview>> {
    if let Ok(Some(cached)) = state.broker.get_json("cache:stats:overview").await {
        if let Ok(v) = serde_json::from_str::<DashboardOverview>(&cached) {
            return Ok(Json(v));
        }
    }
    let data = repo::stats_overview(&state.pool).await?;
    if let Ok(raw) = serde_json::to_string(&data) {
        let _ = state.broker.set_json("cache:stats:overview", &raw, 30).await;
    }
    Ok(Json(data))
}

#[utoipa::path(get, path = "/api/stats/trends", responses((status = 200, body = Vec<TrendPoint>)))]
pub async fn stats_trends(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<TrendPoint>>> {
    if let Ok(Some(cached)) = state.broker.get_json("cache:stats:trends").await {
        if let Ok(v) = serde_json::from_str::<Vec<TrendPoint>>(&cached) {
            return Ok(Json(v));
        }
    }
    let data = repo::stats_trends(&state.pool, 14).await?;
    if let Ok(raw) = serde_json::to_string(&data) {
        let _ = state.broker.set_json("cache:stats:trends", &raw, 30).await;
    }
    Ok(Json(data))
}

#[utoipa::path(get, path = "/api/stats/sources", responses((status = 200, body = Vec<SourcePerfRow>)))]
pub async fn stats_sources(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<SourcePerfRow>>> {
    if let Ok(Some(cached)) = state.broker.get_json("cache:stats:sources").await {
        if let Ok(v) = serde_json::from_str::<Vec<SourcePerfRow>>(&cached) {
            return Ok(Json(v));
        }
    }
    let data = repo::stats_sources(&state.pool).await?;
    if let Ok(raw) = serde_json::to_string(&data) {
        let _ = state.broker.set_json("cache:stats:sources", &raw, 30).await;
    }
    Ok(Json(data))
}

#[utoipa::path(get, path = "/api/stats/costs", responses((status = 200, body = Vec<CostPoint>)))]
pub async fn stats_costs(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<CostPoint>>> {
    if let Ok(Some(cached)) = state.broker.get_json("cache:stats:costs").await {
        if let Ok(v) = serde_json::from_str::<Vec<CostPoint>>(&cached) {
            return Ok(Json(v));
        }
    }
    let data = repo::stats_costs(&state.pool, 14).await?;
    if let Ok(raw) = serde_json::to_string(&data) {
        let _ = state.broker.set_json("cache:stats:costs", &raw, 30).await;
    }
    Ok(Json(data))
}

// ----- SSE Live Feed with Last-Event-ID Replay (FR-7.1) -----

#[derive(Debug, Serialize, ToSchema)]
pub struct CrawlerLogsSnapshot {
    pub logs: Vec<websentinel_core::FindingEvent>,
    pub queues: QueueStats,
    pub is_paused: bool,
    pub sources: Vec<SourceRow>,
    pub discovery_runs: Vec<DiscoveryRunRow>,
}

#[utoipa::path(get, path = "/api/crawler/logs", responses((status = 200, body = CrawlerLogsSnapshot)))]
pub async fn get_crawler_logs(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<CrawlerLogsSnapshot>> {
    let mut logs: Vec<websentinel_core::FindingEvent> = {
        let guard = state.log_buffer.read().await;
        guard.iter().cloned().collect()
    };
    logs.sort_by(|a, b| b.created_at.cmp(&a.created_at));

    let queues = state.broker.queue_stats().await?;
    let is_paused = repo::get_crawler_settings(&state.pool)
        .await
        .map(|s| s.is_paused)
        .unwrap_or(false);
    let sources = repo::list_sources(&state.pool).await.unwrap_or_default();
    let discovery_runs = repo::list_recent_discovery_runs(&state.pool, 15).await.unwrap_or_default();

    Ok(Json(CrawlerLogsSnapshot {
        logs,
        queues,
        is_paused,
        sources,
        discovery_runs,
    }))
}

pub async fn sse_events(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let last_event_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok());

    let backlog = repo::list_system_events_since(&state.pool, last_event_id, 30)
        .await
        .unwrap_or_default();

    let rx = state.broker.subscribe_findings();
    let backlog_stream = tokio_stream::iter(backlog.into_iter().map(|ev| {
        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
        Ok(Event::default().id(ev.id).event(ev.event_type).data(data))
    }));

    let live_stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(ev) => {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
            Some(Ok(Event::default().id(ev.id).event(ev.event_type).data(data)))
        }
        Err(_) => None,
    });

    let combined = backlog_stream.chain(live_stream);
    Ok(Sse::new(combined).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    ))
}

// ----- Manual URL Submission (P1) -----

#[utoipa::path(
    post,
    path = "/api/submissions",
    request_body = ManualSubmissionRequest,
    responses((status = 201, body = ManualSubmissionResponse))
)]
pub async fn submit_manual_url(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<ManualSubmissionRequest>,
) -> ApiResult<(StatusCode, Json<ManualSubmissionResponse>)> {
    require_reviewer(&user)?;
    let manual_src = repo::find_source_by_kind(&state.pool, SourceKind::Manual)
        .await?
        .ok_or_else(|| ApiError::internal("Sumber manual belum tersedia di database."))?;

    let res = state
        .pipeline
        .ingest_candidate(
            &req.url,
            manual_src.id,
            None,
            Some("manual_submit"),
            serde_json::json!({
                "submitted_by": user.id,
                "notes": req.notes
            }),
            true,
            true,
        )
        .await?;

    let Some((domain_id, is_new_domain)) = res else {
        return Err(ApiError::bad_request(
            "URL tidak valid, skema ditolak, atau domain terdaftar pada allowlist resmi.",
        ));
    };

    repo::write_audit(
        &state.pool,
        Some(user.id),
        "submission.manual",
        "domain",
        Some(domain_id),
        serde_json::json!({ "url": req.url }),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(ManualSubmissionResponse {
            domain_id,
            is_new_domain,
            message: if is_new_domain {
                "URL masuk antrean fetch dan analisis."
            } else {
                "URL masuk antrean fetch dan analisis ulang."
            }
            .into(),
        }),
    ))
}

// ----- Admin Endpoints (F10) -----

pub async fn admin_list_sources(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<SourceRow>>> {
    require_admin(&user)?;
    Ok(Json(repo::list_sources(&state.pool).await?))
}

pub async fn admin_create_source(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateSourceRequest>,
) -> ApiResult<(StatusCode, Json<SourceRow>)> {
    require_admin(&user)?;
    if req.interval_secs < 60 {
        return Err(ApiError::bad_request("Interval minimal 60 detik."));
    }
    let row = repo::create_source(
        &state.pool,
        &req.name,
        req.kind,
        req.config,
        req.interval_secs,
        req.trust_level,
        req.is_enabled,
    )
    .await
    .map_err(|e| ApiError::conflict(e.to_string()))?;
    repo::write_audit(&state.pool, Some(user.id), "source.created", "source", Some(row.id), serde_json::json!({"name": row.name})).await?;
    Ok((StatusCode::CREATED, Json(row)))
}

pub async fn admin_patch_source(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<PatchSourceRequest>,
) -> ApiResult<Json<SourceRow>> {
    require_admin(&user)?;
    let row = repo::update_source(
        &state.pool,
        id,
        req.config,
        req.interval_secs,
        req.trust_level,
        req.is_enabled,
    )
    .await?
    .ok_or_else(|| ApiError::not_found("Sumber tidak ditemukan."))?;
    repo::write_audit(&state.pool, Some(user.id), "source.updated", "source", Some(id), serde_json::json!({"is_enabled": row.is_enabled})).await?;
    Ok(Json(row))
}

pub async fn admin_list_allowlist(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<AllowlistRow>>> {
    require_admin(&user)?;
    Ok(Json(repo::list_allowlist(&state.pool).await?))
}

pub async fn admin_create_allowlist(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateAllowlistRequest>,
) -> ApiResult<(StatusCode, Json<AllowlistRow>)> {
    require_admin(&user)?;
    if !matches!(req.match_kind.as_str(), "exact" | "suffix") {
        return Err(ApiError::bad_request("match_kind harus 'exact' atau 'suffix'."));
    }
    let row = repo::insert_allowlist(
        &state.pool,
        &req.pattern,
        &req.match_kind,
        &req.reason,
        Some(user.id),
    )
    .await?;
    repo::write_audit(&state.pool, Some(user.id), "allowlist.added", "allowlist", Some(row.id), serde_json::json!({"pattern": row.pattern})).await?;
    Ok((StatusCode::CREATED, Json(row)))
}

pub async fn admin_delete_allowlist(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    require_admin(&user)?;
    let deleted = repo::delete_allowlist(&state.pool, id).await?;
    if !deleted {
        return Err(ApiError::not_found("Entri allowlist tidak ditemukan."));
    }
    repo::write_audit(&state.pool, Some(user.id), "allowlist.deleted", "allowlist", Some(id), serde_json::json!({})).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

pub async fn admin_list_users(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<UserRow>>> {
    require_admin(&user)?;
    Ok(Json(repo::list_users(&state.pool).await?))
}

pub async fn admin_create_user(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateUserRequest>,
) -> ApiResult<(StatusCode, Json<UserRow>)> {
    require_admin(&user)?;
    if req.password.len() < 8 {
        return Err(ApiError::bad_request("Kata sandi minimal 8 karakter."));
    }
    let hash = websentinel_db::seed::hash_password(&req.password)?;
    let role = req.role.unwrap_or(UserRole::Admin);
    let row = repo::create_user(&state.pool, req.email.trim(), req.display_name.trim(), &hash, role)
        .await
        .map_err(|e| ApiError::conflict(e.to_string()))?;
    repo::write_audit(&state.pool, Some(user.id), "user.created", "user", Some(row.id), serde_json::json!({"email": row.email, "role": row.role})).await?;
    Ok((StatusCode::CREATED, Json(row)))
}

pub async fn admin_patch_user(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<PatchUserRequest>,
) -> ApiResult<Json<UserRow>> {
    require_admin(&user)?;
    let row = repo::update_user(&state.pool, id, req.display_name.as_deref(), req.role, req.is_active)
        .await?
        .ok_or_else(|| ApiError::not_found("Pengguna tidak ditemukan."))?;
    repo::write_audit(&state.pool, Some(user.id), "user.updated", "user", Some(id), serde_json::json!({"role": row.role, "is_active": row.is_active})).await?;
    Ok(Json(row))
}

pub async fn admin_list_lexicon(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<LexiconTermRow>>> {
    require_admin(&user)?;
    Ok(Json(repo::list_lexicon_terms(&state.pool, false).await?))
}

pub async fn admin_create_lexicon(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateLexiconRequest>,
) -> ApiResult<(StatusCode, Json<LexiconTermRow>)> {
    require_admin(&user)?;
    if !(1..=3).contains(&req.tier) {
        return Err(ApiError::bad_request("Tier harus bernilai 1, 2, atau 3."));
    }
    let row = repo::upsert_lexicon_term(
        &state.pool,
        &req.term,
        req.match_kind,
        req.tier,
        req.category,
        &req.applies_to,
        req.is_active,
        "admin",
        req.note.as_deref(),
        Some(user.id),
    )
    .await?;
    let _ = state.broker.publish_lexicon_reload().await;
    let _ = state.pipeline.reload_lexicon().await;
    repo::write_audit(&state.pool, Some(user.id), "lexicon.upserted", "lexicon", Some(row.id), serde_json::json!({"term": row.term})).await?;
    Ok((StatusCode::CREATED, Json(row)))
}

pub async fn admin_patch_lexicon(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<PatchLexiconRequest>,
) -> ApiResult<Json<LexiconTermRow>> {
    require_admin(&user)?;
    let row = repo::update_lexicon_term(&state.pool, id, req.tier, req.is_active, req.note.as_deref())
        .await?
        .ok_or_else(|| ApiError::not_found("Term lexicon tidak ditemukan."))?;
    let _ = state.broker.publish_lexicon_reload().await;
    let _ = state.pipeline.reload_lexicon().await;
    repo::write_audit(&state.pool, Some(user.id), "lexicon.updated", "lexicon", Some(id), serde_json::json!({"is_active": row.is_active})).await?;
    Ok(Json(row))
}

pub async fn admin_import_lexicon(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<ImportLexiconRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    require_admin(&user)?;
    #[derive(Deserialize)]
    struct YamlRoot {
        terms: Vec<CreateLexiconRequest>,
    }
    let parsed: YamlRoot = serde_yaml::from_str(&req.yaml)
        .map_err(|e| ApiError::bad_request(format!("YAML lexicon tidak valid: {e}")))?;
    let mut imported = 0usize;
    for t in parsed.terms {
        if repo::upsert_lexicon_term(
            &state.pool,
            &t.term,
            t.match_kind,
            t.tier,
            t.category,
            &t.applies_to,
            t.is_active,
            "admin",
            t.note.as_deref(),
            Some(user.id),
        )
        .await
        .is_ok()
        {
            imported += 1;
        }
    }
    let _ = state.broker.publish_lexicon_reload().await;
    let _ = state.pipeline.reload_lexicon().await;
    Ok(Json(serde_json::json!({ "imported": imported })))
}

pub async fn admin_suggest_lexicon(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<serde_json::Value>> {
    require_admin(&user)?;
    let suggested = repo::suggest_lexicon_terms_from_confirmed(&state.pool).await?;
    Ok(Json(serde_json::json!({ "suggested_count": suggested })))
}

pub async fn admin_queues(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<AdminQueuesResponse>> {
    require_admin(&user)?;
    let queues = state.broker.queue_stats().await?;
    let dead_letters = repo::list_dead_letters(&state.pool).await?;
    let day = Utc::now().format("%Y%m%d").to_string();
    let spent = state
        .broker
        .get_float(&format!("budget:llm:{day}"))
        .await
        .unwrap_or(0.0);

    Ok(Json(AdminQueuesResponse {
        queues,
        dead_letters,
        llm_configured: state.cfg.has_llm_credentials(),
        llm_model: state.cfg.llm_model.clone(),
        llm_daily_budget_usd: state.cfg.llm_daily_budget_usd,
        llm_spent_today_usd: spent,
        replay_mode: state.cfg.replay_mode,
    }))
}

pub async fn admin_requeue_dead_letter(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    require_admin(&user)?;
    let dl = repo::mark_dead_letter_requeued(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Dead letter tidak ditemukan."))?;

    let domain_id = dl
        .payload
        .get("domain_id")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let url_id = dl.payload.get("url_id").and_then(|v| v.as_i64()).filter(|&v| v > 0);
    let report_id = dl.payload.get("report_id").and_then(|v| v.as_i64()).filter(|&v| v > 0);

    if domain_id > 0 && dl.stream == STREAM_FETCH {
        repo::mark_domain_status(&state.pool, domain_id, DomainStatus::Queued, None).await?;
    }
    state
        .broker
        .enqueue_job(&dl.stream, domain_id, url_id, report_id, 1)
        .await?;
    repo::write_audit(&state.pool, Some(user.id), "dlq.requeued", "dead_letter", Some(id), serde_json::json!({"stream": dl.stream})).await?;
    Ok(Json(serde_json::json!({ "requeued": true, "id": id })))
}

pub async fn admin_get_crawler_settings(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<CrawlerSettingsRow>> {
    require_admin(&user)?;
    Ok(Json(repo::get_crawler_settings(&state.pool).await?))
}

pub async fn admin_patch_crawler_settings(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(req): Json<repo::UpdateCrawlerSettings>,
) -> ApiResult<Json<CrawlerSettingsRow>> {
    require_admin(&user)?;
    if let Some(v) = req.fetch_concurrency {
        if !(1..=200).contains(&v) {
            return Err(ApiError::bad_request("fetch_concurrency harus antara 1 sampai 200."));
        }
    }
    if let Some(v) = req.per_host_min_interval_secs {
        if !(1..=3600).contains(&v) {
            return Err(ApiError::bad_request("per_host_min_interval_secs harus antara 1 sampai 3600 detik."));
        }
    }
    if let Some(v) = req.connect_timeout_secs {
        if !(2..=30).contains(&v) {
            return Err(ApiError::bad_request("connect_timeout_secs harus antara 2 sampai 30 detik."));
        }
    }
    if let Some(v) = req.total_timeout_secs {
        if !(5..=60).contains(&v) {
            return Err(ApiError::bad_request("total_timeout_secs harus antara 5 sampai 60 detik."));
        }
    }
    if let Some(v) = req.max_redirects {
        if !(0..=10).contains(&v) {
            return Err(ApiError::bad_request("max_redirects harus antara 0 sampai 10."));
        }
    }
    if let Some(v) = req.max_body_kb {
        if !(128..=10240).contains(&v) {
            return Err(ApiError::bad_request("max_body_kb harus antara 128 sampai 10240 KB."));
        }
    }
    if let Some(v) = req.refetch_after_days {
        if !(1..=90).contains(&v) {
            return Err(ApiError::bad_request("refetch_after_days harus antara 1 sampai 90 hari."));
        }
    }
    if let Some(v) = req.max_attempts {
        if !(1..=10).contains(&v) {
            return Err(ApiError::bad_request("max_attempts harus antara 1 sampai 10."));
        }
    }
    if let Some(v) = req.t_llm {
        if !(0..=100).contains(&v) {
            return Err(ApiError::bad_request("t_llm harus antara 0 sampai 100."));
        }
    }
    if let Some(v) = req.llm_daily_budget_usd {
        if v < 0.0 || !v.is_finite() {
            return Err(ApiError::bad_request("llm_daily_budget_usd harus >= 0."));
        }
    }

    let updated = repo::update_crawler_settings(&state.pool, &req, user.id).await?;
    repo::write_audit(
        &state.pool,
        Some(user.id),
        "crawler_settings.updated",
        "crawler_settings",
        Some(1),
        serde_json::to_value(&updated).unwrap_or_default(),
    )
    .await?;
    Ok(Json(updated))
}

pub async fn admin_run_source_now(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    require_admin(&user)?;
    let (candidates_seen, new_domains) = state
        .pipeline
        .run_single_source_now(id)
        .await
        .map_err(|e| ApiError::bad_request(format!("Gagal menjalankan sumber discovery: {e}")))?;

    repo::write_audit(
        &state.pool,
        Some(user.id),
        "source.run_now",
        "source",
        Some(id),
        serde_json::json!({ "candidates_seen": candidates_seen, "new_domains": new_domains }),
    )
    .await?;

    Ok(Json(serde_json::json!({
        "source_id": id,
        "candidates_seen": candidates_seen,
        "new_domains": new_domains
    })))
}

pub async fn admin_list_discovery_runs(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<DiscoveryRunRow>>> {
    require_admin(&user)?;
    Ok(Json(repo::list_recent_discovery_runs(&state.pool, 20).await?))
}

// ----- Hackathon 303 Forensics, Dossier & claims.json -----

#[derive(Debug, Serialize, ToSchema)]
pub struct HackathonDossierResponse {
    pub submission_id: String,
    pub claims: HackathonClaimsJson,
    pub claims_json_pretty: String,
    pub score: HackathonScoreBreakdown,
    pub checklist: HackathonChecklistReport,
    pub forensics: DomainHackathonForensics,
    pub cluster_members: Vec<ClusterMemberEvidence>,
    pub existing_submission: Option<HackathonSubmissionRow>,
}

#[derive(Debug, Deserialize)]
pub struct HackathonExportQuery {
    pub format: Option<String>,
    pub save: Option<bool>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchHackathonForensicsRequest {
    pub archive_permalink: Option<String>,
    pub origin_ip_leak: Option<String>,
    pub min_deposit: Option<String>,
    pub min_withdraw: Option<String>,
    pub operating_hours: Option<String>,
    pub write_rollback_note: Option<String>,
    pub safe_browsing: Option<String>,
    pub google_index_count: Option<i64>,
    pub google_index_query: Option<String>,
    pub play_store_status: Option<String>,
    pub add_ticket: Option<AbuseTicketRecord>,
    pub add_payment_instrument: Option<PaymentInstrument>,
}

async fn load_hackathon_input(
    state: &AppState,
    domain_id: i64,
    role: UserRole,
) -> ApiResult<(
    HackathonDossierInput,
    Option<HackathonSubmissionRow>,
)> {
    let domain = repo::get_domain(&state.pool, domain_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Domain tidak ditemukan."))?;
    let snap_id = domain
        .latest_snapshot_id
        .ok_or_else(|| ApiError::bad_request("Domain belum memiliki snapshot bukti."))?;
    let snapshot = repo::get_snapshot(&state.pool, snap_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Snapshot tidak ditemukan."))?;
    let analysis = if let Some(aid) = domain.latest_analysis_id {
        repo::get_analysis(&state.pool, aid).await?
    } else {
        None
    };
    let intel = repo::get_domain_intel(&state.pool, domain.id).await?;
    let entities = mask_entities_if_viewer(role, repo::list_domain_entities(&state.pool, domain.id).await?);
    let forensics = repo::get_domain_forensics(&state.pool, domain.id)
        .await?
        .unwrap_or_default();

    let existing_sub = repo::get_hackathon_submission_by_domain(&state.pool, domain.id).await?;
    let submission_id = match &existing_sub {
        Some(s) => s.submission_id.clone(),
        None => repo::next_hackathon_submission_id_preview(&state.pool)
            .await
            .unwrap_or_else(|_| format!("SUB-{:06}", domain.id)),
    };

    // Build independent cluster member matrix when domain belongs to a cluster
    let mut cluster_members = Vec::new();
    if let Some(cid) = domain.cluster_id {
        if let Ok(Some((_, mems, _, _))) = repo::get_cluster_detail(&state.pool, cid).await {
            for mem in mems.into_iter().take(25) {
                let mem_ents = repo::list_domain_entities(&state.pool, mem.id)
                    .await
                    .unwrap_or_default();
                let mem_forensics = repo::get_domain_forensics(&state.pool, mem.id)
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let mem_snap = if let Some(msid) = mem.latest_snapshot_id {
                    repo::get_snapshot(&state.pool, msid).await.ok().flatten()
                } else {
                    None
                };

                let mut tracker_ids = Vec::new();
                for e in &mem_ents {
                    if e.kind == EntityKind::AnalyticsId {
                        tracker_ids.push(e.value.clone());
                    }
                }
                let san_domains = mem_snap
                    .as_ref()
                    .and_then(|s| s.tls.as_ref())
                    .and_then(|t| t.get("san"))
                    .and_then(|a| a.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();

                let mut signal_classes = Vec::new();
                if mem_forensics.favicon_mmh3.is_some() || !tracker_ids.is_empty() {
                    signal_classes.push(SignalClass::ContentTracker);
                }
                if san_domains.len() > 1 || !mem_forensics.ads_audit.apk_packages.is_empty() {
                    signal_classes.push(SignalClass::Certificate);
                }
                if mem_forensics.origin_ip_leak.is_some()
                    || mem_ents.iter().any(|e| matches!(e.kind, EntityKind::Ip | EntityKind::Nameserver))
                {
                    signal_classes.push(SignalClass::Infrastructure);
                }

                cluster_members.push(ClusterMemberEvidence {
                    domain_id: mem.id,
                    site_key: mem.site_key,
                    favicon_mmh3: mem_forensics.favicon_mmh3,
                    tracker_ids,
                    san_domains,
                    origin_ip: mem_forensics.origin_ip_leak,
                    apk_packages: mem_forensics.ads_audit.apk_packages,
                    signal_classes,
                });
            }
        }
    }

    let mut screenshots = Vec::new();
    if let Some(key) = snapshot.screenshot_object_key.as_deref() {
        let data_uri = if let Ok(bytes) = state.evidence.read_bytes(key).await {
            let mime = detect_image_mime(&bytes);
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            Some(format!("data:{mime};base64,{b64}"))
        } else {
            None
        };
        screenshots.push(DossierScreenshot {
            slot: "main".into(),
            label: "Screenshot 01 | Halaman utama".into(),
            url: snapshot
                .final_url
                .clone()
                .unwrap_or_else(|| snapshot.requested_url.clone()),
            captured_at_wib: format_wib(snapshot.fetched_at),
            viewport: "1440x900".into(),
            data_uri,
        });
    }

    let netra_host = state
        .cfg
        .llm_api_base_url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("api.netra.sh");
    let ai_descriptor = format!("{} via {}", state.cfg.llm_model, netra_host);
    let ai_used = vec![ai_descriptor.clone()];
    let ai_method_note = format!(
        "Model {} digunakan untuk klasifikasi kategori, ekstraksi field pembayaran, dan penyusunan ringkasan. Seluruh klaim tetap diverifikasi manual terhadap respons HTTP mentah.",
        ai_descriptor
    );

    let input = HackathonDossierInput {
        submission_id,
        team: state.cfg.hackathon_team_name.clone(),
        contact: state.cfg.hackathon_contact_email.clone(),
        found_at: snapshot.fetched_at,
        submitted_at: Utc::now(),
        domain,
        snapshot,
        analysis,
        intel,
        entities,
        forensics,
        cluster_id: None,
        cluster_members,
        screenshots,
        tools_used: vec![
            "websentinel-id".into(),
            "reqwest-ssrf-fetcher".into(),
            "crt.sh".into(),
            "hickory-dns".into(),
        ],
        ai_used,
        ai_method_note,
    };
    let mut input = input;
    input.cluster_id = input.domain.cluster_id;

    Ok((input, existing_sub))
}

pub async fn get_domain_hackathon_dossier(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<HackathonDossierResponse>> {
    let (input, existing_sub) = load_hackathon_input(&state, id, user.role).await?;
    let pkg: HackathonPackage = build_hackathon_package(&input);
    Ok(Json(HackathonDossierResponse {
        submission_id: pkg.claims.submission_id.clone(),
        claims: pkg.claims,
        claims_json_pretty: pkg.claims_json_pretty,
        score: pkg.score,
        checklist: pkg.checklist,
        forensics: input.forensics,
        cluster_members: input.cluster_members,
        existing_submission: existing_sub,
    }))
}

pub async fn trigger_domain_hackathon_collect(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<DomainHackathonForensics>> {
    require_reviewer(&user)?;
    let forensics = state
        .pipeline
        .run_hackathon_deep_collect(id)
        .await
        .map_err(|e| ApiError::conflict(format!("Gagal mengumpulkan bukti Hackathon: {e}")))?;
    repo::write_audit(
        &state.pool,
        Some(user.id),
        "domain.hackathon_collect",
        "domain",
        Some(id),
        serde_json::json!({
            "subpages": forensics.subpages.len(),
            "deep_probes": forensics.deep_probes.len(),
            "favicon_mmh3": forensics.favicon_mmh3,
        }),
    )
    .await?;
    Ok(Json(forensics))
}

pub async fn patch_domain_hackathon_forensics(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<PatchHackathonForensicsRequest>,
) -> ApiResult<Json<DomainHackathonForensics>> {
    require_reviewer(&user)?;
    let _ = repo::get_domain(&state.pool, id)
        .await?
        .ok_or_else(|| ApiError::not_found("Domain tidak ditemukan."))?;
    let mut f = repo::get_domain_forensics(&state.pool, id)
        .await?
        .unwrap_or_default();

    if let Some(v) = req.archive_permalink {
        f.archive_permalink = Some(v).filter(|s| !s.trim().is_empty());
    }
    if let Some(v) = req.origin_ip_leak {
        f.origin_ip_leak = Some(v).filter(|s| !s.trim().is_empty());
    }
    if let Some(v) = req.min_deposit {
        f.min_deposit = Some(v).filter(|s| !s.trim().is_empty());
    }
    if let Some(v) = req.min_withdraw {
        f.min_withdraw = Some(v).filter(|s| !s.trim().is_empty());
    }
    if let Some(v) = req.operating_hours {
        f.operating_hours = Some(v).filter(|s| !s.trim().is_empty());
    }
    if let Some(v) = req.write_rollback_note {
        f.write_rollback_note = Some(v).filter(|s| !s.trim().is_empty());
    }
    if let Some(v) = req.safe_browsing {
        f.baseline.safe_browsing = v;
    }
    if let Some(v) = req.google_index_count {
        f.baseline.google_index_count = Some(v);
    }
    if let Some(v) = req.google_index_query {
        f.baseline.google_index_query = Some(v);
    }
    if let Some(v) = req.play_store_status {
        f.baseline.play_store_status = Some(v);
    }
    if let Some(ticket) = req.add_ticket {
        if ticket.ref_id.trim().is_empty() {
            return Err(ApiError::bad_request("Nomor tiket / ref_id tidak boleh kosong."));
        }
        f.abuse_tickets.push(ticket);
    }
    if let Some(inst) = req.add_payment_instrument {
        f.payment_instruments.push(inst);
    }

    repo::upsert_domain_forensics(&state.pool, id, &f).await?;
    Ok(Json(f))
}

pub async fn export_domain_hackathon_dossier(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<HackathonExportQuery>,
) -> ApiResult<Response> {
    let (input, _) = load_hackathon_input(&state, id, user.role).await?;
    let pkg = build_hackathon_package(&input);
    let fmt = q.format.as_deref().unwrap_or("pdf").to_ascii_lowercase();

    if q.save.unwrap_or(false) {
        let _ = repo::save_hackathon_submission(
            &state.pool,
            id,
            input.cluster_id,
            &pkg.claims,
            input.found_at,
            pkg.score.raw_total as i32,
            pkg.score.capped_total as i32,
            true,
        )
        .await?;
    }

    let safe_name = pkg.claims.seed_domain.replace('.', "-");
    match fmt.as_str() {
        "claims" | "json" | "hackathon" => Ok((
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
                (
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_str(&format!(
                        "attachment; filename=\"{safe_name}-claims.json\""
                    ))
                    .unwrap(),
                ),
            ],
            pkg.claims_json_pretty.into_bytes(),
        )
            .into_response()),
        "websentinel" | "websentinel_json" => {
            let full_bundle = serde_json::json!({
                "format": "websentinel-forensic-v1",
                "exported_at_wib": format_wib(Utc::now()),
                "domain": input.domain,
                "snapshot": input.snapshot,
                "analysis": input.analysis,
                "intel": input.intel,
                "entities": input.entities,
                "forensics": input.forensics,
                "cluster_members": input.cluster_members,
                "hackathon_claims": pkg.claims,
                "hackathon_score": pkg.score,
                "hackathon_checklist": pkg.checklist,
            });
            let bytes = serde_json::to_vec_pretty(&full_bundle).map_err(anyhow::Error::from)?;
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_str(&format!(
                            "attachment; filename=\"{safe_name}-websentinel.json\""
                        ))
                        .unwrap(),
                    ),
                ],
                bytes,
            )
                .into_response())
        }
        "html" => Ok((
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            )],
            pkg.html.into_bytes(),
        )
            .into_response()),
        "pdf" => {
            let pdf_bytes = export_hackathon_dossier_pdf(
                &pkg,
                &input,
                state.cfg.chromium_bin.as_deref(),
            )
            .await?;
            let has_text_layer = pdf_bytes.windows(3).any(|w| w == b" Tj" || w == b" TJ")
                || pdf_bytes.windows(5).any(|w| w == b"/Font");
            let check = validate_hackathon_checklist(
                &input,
                &pkg.claims,
                &pkg.score,
                pdf_bytes.len(),
                has_text_layer,
            );
            if pdf_bytes.len() > 25 * 1024 * 1024 {
                return Err(ApiError::conflict("Ukuran PDF melebihi batas 25 MB Hackathon 303."));
            }
            let checklist_header = if check.passed { "pass" } else { "warn" };
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, HeaderValue::from_static("application/pdf")),
                    (
                        header::HeaderName::from_static("x-hackathon-checklist"),
                        HeaderValue::from_static(checklist_header),
                    ),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_str(&format!(
                            "attachment; filename=\"{safe_name}-dossier.pdf\""
                        ))
                        .unwrap(),
                    ),
                ],
                pdf_bytes,
            )
                .into_response())
        }
        _ => Err(ApiError::bad_request("Format ekspor harus pdf, claims, atau html.")),
    }
}

pub async fn list_hackathon_submissions(
    AuthUser(_user): AuthUser,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<HackathonSubmissionRow>>> {
    Ok(Json(repo::list_hackathon_submissions(&state.pool).await?))
}
