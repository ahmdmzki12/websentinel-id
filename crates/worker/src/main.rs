use anyhow::Result;
use clap::{Parser, ValueEnum};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing_subscriber::{EnvFilter, fmt};
use websentinel_core::AppConfig;
use websentinel_core::broker::{
    STREAM_ANALYZE, STREAM_FETCH, STREAM_RECHECK, STREAM_REPORT, build_broker,
};
use websentinel_worker::pipeline::PipelineCtx;
use websentinel_worker::replay::run_replay_fixtures;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum WorkerRole {
    Scheduler,
    Fetch,
    Analyze,
    Recheck,
    Report,
    All,
}

#[derive(Debug, Parser)]
#[command(name = "websentinel-worker", about = "WebSentinel ID background pipeline worker")]
struct Cli {
    #[arg(long, value_enum, default_value = "all")]
    role: WorkerRole,
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let _ = dotenvy::dotenv();
    fmt()
        .json()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let cfg = AppConfig::from_env();

    let pool = websentinel_db::connect_pool(&cfg.database_url).await?;
    websentinel_db::run_migrations(&pool).await?;
    websentinel_db::seed::seed_all(&pool, &cfg).await?;

    let broker = build_broker(&cfg.redis_url).await?;
    let ctx = PipelineCtx::new(pool, broker.clone(), cfg.clone()).await?;

    if cfg.replay_mode {
        let fixture_path = cfg.fixtures_dir.join("replay_sites.json");
        let _ = run_replay_fixtures(&ctx, &fixture_path).await;
    }

    let consumer_name = format!("worker-{}", std::process::id());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Subscribe to lexicon:reload Pub/Sub
    {
        let c = ctx.clone();
        let mut rx = broker.subscribe_lexicon_reload();
        tokio::spawn(async move {
            while rx.recv().await.is_ok() {
                if let Err(e) = c.reload_lexicon().await {
                    tracing::error!(error = %e, "Failed reloading lexicon");
                }
            }
        });
    }

    let mut handles = Vec::new();
    let run_sched = matches!(cli.role, WorkerRole::Scheduler | WorkerRole::All);
    let run_fetch = matches!(cli.role, WorkerRole::Fetch | WorkerRole::All);
    let run_analyze = matches!(cli.role, WorkerRole::Analyze | WorkerRole::All);
    let run_recheck = matches!(cli.role, WorkerRole::Recheck | WorkerRole::All);
    let run_report = matches!(cli.role, WorkerRole::Report | WorkerRole::All);

    if run_sched {
        let cs_ctx = ctx.clone();
        let cs_srx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            cs_ctx.run_certstream_supervisor(cs_srx).await;
        }));

        let c = ctx.clone();
        let mut srx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            let mut sched_tick = tokio::time::interval(Duration::from_secs(10));
            let mut reconcile_tick = tokio::time::interval(Duration::from_secs(60));
            let mut retention_tick = tokio::time::interval(Duration::from_secs(3600));
            loop {
                tokio::select! {
                    _ = srx.changed() => break,
                    _ = sched_tick.tick() => {
                        if let Err(e) = c.run_scheduler_tick().await {
                            tracing::error!(error = %e, "Scheduler tick error");
                        }
                    }
                    _ = reconcile_tick.tick() => {
                        if let Err(e) = c.run_reconciler_tick().await {
                            tracing::error!(error = %e, "Reconciler tick error");
                        }
                    }
                    _ = retention_tick.tick() => {
                        let _ = c.run_retention_tick().await;
                    }
                }
            }
        }));
    }

    if run_fetch {
        handles.push(spawn_stream_loop(
            ctx.clone(),
            STREAM_FETCH,
            consumer_name.clone(),
            shutdown_rx.clone(),
            |c, job| async move { c.process_fetch_job(&job).await },
        ));
    }

    if run_analyze {
        handles.push(spawn_stream_loop(
            ctx.clone(),
            STREAM_ANALYZE,
            consumer_name.clone(),
            shutdown_rx.clone(),
            |c, job| async move { c.process_analyze_job(&job).await },
        ));
    }

    if run_recheck {
        handles.push(spawn_stream_loop(
            ctx.clone(),
            STREAM_RECHECK,
            consumer_name.clone(),
            shutdown_rx.clone(),
            |c, job| async move { c.process_recheck_job(&job).await },
        ));
    }

    if run_report {
        handles.push(spawn_stream_loop(
            ctx.clone(),
            STREAM_REPORT,
            consumer_name.clone(),
            shutdown_rx.clone(),
            |_c, job| async move {
                tracing::info!(report_id = ?job.report_id, "Processed background report job");
                Ok(())
            },
        ));
    }

    tracing::info!(role = ?cli.role, consumer = %consumer_name, "WebSentinel worker started");
    tokio::signal::ctrl_c().await?;
    tracing::info!("Shutdown signal received, draining in-flight jobs (max 30s)...");
    let _ = shutdown_tx.send(true);

    let _ = tokio::time::timeout(Duration::from_secs(30), async {
        for h in handles {
            let _ = h.await;
        }
    })
    .await;

    Ok(())
}

fn spawn_stream_loop<F, Fut>(
    ctx: Arc<PipelineCtx>,
    stream: &'static str,
    consumer: String,
    mut shutdown_rx: watch::Receiver<bool>,
    handler: F,
) -> tokio::task::JoinHandle<()>
where
    F: Fn(Arc<PipelineCtx>, websentinel_core::JobMessage) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    tokio::spawn(async move {
        let mut last_claim = tokio::time::Instant::now();
        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            // Periodic XAUTOCLAIM (min-idle 5 minutes) every 60s
            if last_claim.elapsed() >= Duration::from_secs(60) {
                last_claim = tokio::time::Instant::now();
                if let Ok(stale) = ctx.broker.autoclaim_stale(stream, &consumer, 300_000, 10).await {
                    for job in stale {
                        if handler(ctx.clone(), job.clone()).await.is_ok() {
                            let _ = ctx.broker.ack_job(stream, &job.id).await;
                        }
                    }
                }
            }

            tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = ctx.broker.read_jobs(stream, &consumer, 10, 2000) => {
                    match res {
                        Ok(jobs) => {
                            for job in jobs {
                                match handler(ctx.clone(), job.clone()).await {
                                    Ok(()) => {
                                        let _ = ctx.broker.ack_job(stream, &job.id).await;
                                    }
                                    Err(e) => {
                                        tracing::error!(stream, job_id = %job.id, error = %e, "Worker job failed");
                                        let _ = ctx.broker.ack_job(stream, &job.id).await;
                                        if job.attempt < ctx.cfg.max_attempts {
                                            let _ = ctx.broker.schedule_retry(&job, 60 * job.attempt as u64).await;
                                        } else {
                                            let _ = websentinel_db::repo::insert_dead_letter(
                                                &ctx.pool,
                                                stream,
                                                serde_json::to_value(&job).unwrap_or_default(),
                                                &e.to_string(),
                                                job.attempt,
                                            ).await;
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(stream, error = %e, "Stream read error");
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }
                }
            }
        }
    })
}
