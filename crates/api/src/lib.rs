pub mod auth;
pub mod error;
pub mod openapi;
pub mod routes;

use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use metrics_exporter_prometheus::PrometheusHandle;
use sqlx::PgPool;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::compression::CompressionLayer;
use tower_http::cors::CorsLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;
use websentinel_core::{AppConfig, FindingEvent, StateBroker};
use websentinel_fetcher::storage::EvidenceStore;
use websentinel_worker::pipeline::PipelineCtx;

pub const MAX_CRAWLER_LOG_BUFFER: usize = 300;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub broker: Arc<dyn StateBroker>,
    pub cfg: AppConfig,
    pub evidence: EvidenceStore,
    pub pipeline: Arc<PipelineCtx>,
    pub metrics_handle: Option<PrometheusHandle>,
    pub log_buffer: Arc<RwLock<VecDeque<FindingEvent>>>,
}

impl AppState {
    /// Subscribe to broker findings/crawler events and keep an in-memory rolling log buffer.
    pub async fn init_log_buffer(&self) {
        if let Ok(backlog) = websentinel_db::repo::list_system_events_since(&self.pool, None, 40).await {
            let mut guard = self.log_buffer.write().await;
            for ev in backlog {
                if guard.len() >= MAX_CRAWLER_LOG_BUFFER {
                    guard.pop_front();
                }
                guard.push_back(ev);
            }
        }
        let mut rx = self.broker.subscribe_findings();
        let buf = self.log_buffer.clone();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        let mut guard = buf.write().await;
                        if !guard.iter().any(|x| x.id == ev.id) {
                            if guard.len() >= MAX_CRAWLER_LOG_BUFFER {
                                guard.pop_front();
                            }
                            guard.push_back(ev);
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }
}

pub fn build_router(state: AppState) -> Router {
    let cors_origins: Vec<HeaderValue> = state
        .cfg
        .cors_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();

    let cors = CorsLayer::new()
        .allow_origin(cors_origins)
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            header::ACCEPT,
            HeaderName::from_static("x-requested-with"),
            HeaderName::from_static("last-event-id"),
        ]);

    let openapi_doc = openapi::ApiDoc::openapi();

    Router::new()
        .route("/healthz", get(routes::healthz))
        .route("/readyz", get(routes::readyz))
        .route(
            "/metrics",
            get({
                let handle = state.metrics_handle.clone();
                move || async move {
                    handle
                        .as_ref()
                        .map(|h| h.render())
                        .unwrap_or_else(|| "# metrics unavailable\n".into())
                }
            }),
        )
        .route(
            "/api/openapi.json",
            get(move || async move { Json(openapi_doc.clone()) }),
        )
        // Auth
        .route("/api/auth/login", post(routes::login))
        .route("/api/auth/logout", post(routes::logout))
        .route("/api/auth/me", get(routes::me))
        // Domains
        .route("/api/domains", get(routes::list_domains))
        .route("/api/domains/{id}", get(routes::get_domain_detail))
        .route("/api/domains/{id}/snapshots", get(routes::list_domain_snapshots))
        .route("/api/domains/{id}/screenshot", post(routes::trigger_domain_screenshot))
        .route("/api/snapshots/{id}/screenshot", get(routes::get_snapshot_screenshot))
        .route("/api/snapshots/{id}/html", get(routes::get_snapshot_html))
        .route("/api/domains/{id}/recheck", post(routes::trigger_domain_recheck))
        .route("/api/domains/{id}/cloaking-probe", post(routes::trigger_domain_cloaking_probe))
        // Hackathon 303 Dossier, claims.json & deep collection
        .route("/api/domains/{id}/hackathon-dossier", get(routes::get_domain_hackathon_dossier))
        .route("/api/domains/{id}/hackathon-collect", post(routes::trigger_domain_hackathon_collect))
        .route("/api/domains/{id}/hackathon-forensics", patch(routes::patch_domain_hackathon_forensics))
        .route("/api/domains/{id}/hackathon-export", get(routes::export_domain_hackathon_dossier))
        .route("/api/hackathon/submissions", get(routes::list_hackathon_submissions))
        // Review
        .route("/api/review-queue", get(routes::get_review_queue))
        .route("/api/domains/{id}/reviews", post(routes::submit_review))
        // Clusters & Entities
        .route("/api/clusters", get(routes::list_clusters))
        .route("/api/clusters/{id}", get(routes::get_cluster_detail))
        .route("/api/clusters/{id}/bulk-review", post(routes::bulk_review_cluster))
        .route("/api/entities", get(routes::list_entities))
        // Reports
        .route("/api/reports/channels", get(routes::list_report_channels))
        .route("/api/reports", get(routes::list_reports).post(routes::create_report))
        .route("/api/reports/{id}", get(routes::get_report_detail).patch(routes::patch_report))
        .route("/api/reports/{id}/items", post(routes::add_report_item))
        .route("/api/reports/{id}/transition", post(routes::transition_report))
        .route("/api/reports/{id}/export", get(routes::export_report))
        // Stats & SSE
        .route("/api/stats/overview", get(routes::stats_overview))
        .route("/api/stats/trends", get(routes::stats_trends))
        .route("/api/stats/sources", get(routes::stats_sources))
        .route("/api/stats/costs", get(routes::stats_costs))
        .route("/api/events", get(routes::sse_events))
        .route("/api/crawler/logs", get(routes::get_crawler_logs))
        // Manual submission
        .route("/api/submissions", post(routes::submit_manual_url))
        // Admin
        .route("/api/admin/crawler-settings", get(routes::admin_get_crawler_settings).patch(routes::admin_patch_crawler_settings))
        .route("/api/admin/sources", get(routes::admin_list_sources).post(routes::admin_create_source))
        .route("/api/admin/sources/{id}", patch(routes::admin_patch_source))
        .route("/api/admin/sources/{id}/run", post(routes::admin_run_source_now))
        .route("/api/admin/discovery-runs", get(routes::admin_list_discovery_runs))
        .route("/api/admin/allowlist", get(routes::admin_list_allowlist).post(routes::admin_create_allowlist))
        .route("/api/admin/allowlist/{id}", delete(routes::admin_delete_allowlist))
        .route("/api/admin/users", get(routes::admin_list_users).post(routes::admin_create_user))
        .route("/api/admin/users/{id}", patch(routes::admin_patch_user))
        .route("/api/admin/lexicon", get(routes::admin_list_lexicon).post(routes::admin_create_lexicon))
        .route("/api/admin/lexicon/{id}", patch(routes::admin_patch_lexicon))
        .route("/api/admin/lexicon/import", post(routes::admin_import_lexicon))
        .route("/api/admin/lexicon/suggest", post(routes::admin_suggest_lexicon))
        .route("/api/admin/queues", get(routes::admin_queues))
        .route("/api/admin/dead-letters/{id}/requeue", post(routes::admin_requeue_dead_letter))
        .layer(cors)
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::REFERRER_POLICY,
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'"),
        ))
        .with_state(state)
}
