use crate::types::{FindingEvent, SessionUser};
use anyhow::{Context, Result};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::{Mutex, broadcast};

pub const STREAM_FETCH: &str = "jobs:fetch";
pub const STREAM_ANALYZE: &str = "jobs:analyze";
pub const STREAM_RECHECK: &str = "jobs:recheck";
pub const STREAM_REPORT: &str = "jobs:report";
pub const RETRY_ZSET: &str = "jobs:retry";
pub const CONSUMER_GROUP: &str = "workers";
pub const PUBSUB_FINDINGS: &str = "ev:findings";
pub const PUBSUB_LEXICON_RELOAD: &str = "lexicon:reload";

/// Atomic Lua script moving due jobs from `jobs:retry` ZSET back to their target streams.
const LUA_MOVE_DUE_RETRIES: &str = r#"
local due = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, tonumber(ARGV[2]))
local moved = 0
for _, item in ipairs(due) do
  if redis.call('ZREM', KEYS[1], item) == 1 then
    local ok, obj = pcall(cjson.decode, item)
    if ok and obj and obj.stream then
      redis.call('XADD', obj.stream, 'MAXLEN', '~', 100000, '*',
        'domain_id', tostring(obj.domain_id or 0),
        'url_id', tostring(obj.url_id or 0),
        'report_id', tostring(obj.report_id or 0),
        'attempt', tostring(obj.attempt or 1),
        'enqueued_at', tostring(obj.enqueued_at or ''))
      moved = moved + 1
    end
  end
end
return moved
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobMessage {
    pub id: String,
    pub stream: String,
    pub domain_id: i64,
    pub url_id: Option<i64>,
    pub report_id: Option<i64>,
    pub attempt: i16,
    pub enqueued_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct QueueStats {
    pub fetch_len: i64,
    pub analyze_len: i64,
    pub recheck_len: i64,
    pub report_len: i64,
    pub retry_len: i64,
    pub backend: String,
}

#[async_trait]
pub trait StateBroker: Send + Sync {
    async fn ping(&self) -> Result<()>;
    async fn ensure_groups(&self) -> Result<()>;

    async fn enqueue_job(
        &self,
        stream: &str,
        domain_id: i64,
        url_id: Option<i64>,
        report_id: Option<i64>,
        attempt: i16,
    ) -> Result<String>;

    async fn read_jobs(
        &self,
        stream: &str,
        consumer: &str,
        count: usize,
        block_ms: usize,
    ) -> Result<Vec<JobMessage>>;

    async fn ack_job(&self, stream: &str, message_id: &str) -> Result<()>;

    async fn autoclaim_stale(
        &self,
        stream: &str,
        consumer: &str,
        min_idle_ms: u64,
        count: usize,
    ) -> Result<Vec<JobMessage>>;

    async fn schedule_retry(&self, job: &JobMessage, delay_secs: u64) -> Result<()>;
    async fn move_due_retries(&self, limit: usize) -> Result<usize>;
    async fn queue_stats(&self) -> Result<QueueStats>;

    // Deduplication, rate limits, quotas, LLM budget, cache, sessions
    async fn set_nx_ex(&self, key: &str, value: &str, ttl_secs: u64) -> Result<bool>;
    async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<i64>;
    async fn incr_float_with_ttl(&self, key: &str, delta: f64, ttl_secs: u64) -> Result<f64>;
    async fn get_float(&self, key: &str) -> Result<f64>;
    async fn get_json(&self, key: &str) -> Result<Option<String>>;
    async fn set_json(&self, key: &str, value: &str, ttl_secs: u64) -> Result<()>;
    async fn del_key(&self, key: &str) -> Result<()>;

    // Sessions (sess:<id>, TTL 12h)
    async fn save_session(&self, session_id: &str, user: &SessionUser, ttl_secs: u64) -> Result<()>;
    async fn load_session(&self, session_id: &str) -> Result<Option<SessionUser>>;
    async fn delete_session(&self, session_id: &str) -> Result<()>;

    // Pub/Sub
    async fn publish_finding(&self, event: &FindingEvent) -> Result<()>;
    fn subscribe_findings(&self) -> broadcast::Receiver<FindingEvent>;
    async fn publish_lexicon_reload(&self) -> Result<()>;
    fn subscribe_lexicon_reload(&self) -> broadcast::Receiver<()>;
}

pub async fn build_broker(redis_url: &str) -> Result<Arc<dyn StateBroker>> {
    if redis_url.starts_with("memory://") || redis_url.eq_ignore_ascii_case("memory") {
        tracing::warn!("Using in-memory StateBroker (local dev mode without Redis)");
        return Ok(Arc::new(MemoryBroker::new()));
    }
    let broker = RedisBroker::connect(redis_url).await?;
    broker.ensure_groups().await?;
    Ok(Arc::new(broker))
}

pub struct RedisBroker {
    client: redis::Client,
    conn: redis::aio::ConnectionManager,
    findings_tx: broadcast::Sender<FindingEvent>,
    lexicon_tx: broadcast::Sender<()>,
}

impl RedisBroker {
    pub async fn connect(redis_url: &str) -> Result<Self> {
        let client = redis::Client::open(redis_url).context("invalid REDIS_URL")?;
        let conn = redis::aio::ConnectionManager::new(client.clone())
            .await
            .context("failed connecting to Redis")?;
        let (findings_tx, _) = broadcast::channel(512);
        let (lexicon_tx, _) = broadcast::channel(32);

        // Background subscriber bridges Redis Pub/Sub into local broadcast channels
        let sub_client = client.clone();
        let ftx = findings_tx.clone();
        let ltx = lexicon_tx.clone();
        tokio::spawn(async move {
            loop {
                match sub_client.get_async_pubsub().await {
                    Ok(mut ps) => {
                        if ps.subscribe(PUBSUB_FINDINGS).await.is_ok()
                            && ps.subscribe(PUBSUB_LEXICON_RELOAD).await.is_ok()
                        {
                            use tokio_stream::StreamExt;
                            let mut stream = ps.on_message();
                            while let Some(msg) = stream.next().await {
                                let ch = msg.get_channel_name();
                                if ch == PUBSUB_FINDINGS {
                                    if let Ok(payload) = msg.get_payload::<String>() {
                                        if let Ok(ev) = serde_json::from_str::<FindingEvent>(&payload) {
                                            let _ = ftx.send(ev);
                                        }
                                    }
                                } else if ch == PUBSUB_LEXICON_RELOAD {
                                    let _ = ltx.send(());
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Redis Pub/Sub disconnected, retrying in 3s");
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            }
        });

        Ok(Self {
            client,
            conn,
            findings_tx,
            lexicon_tx,
        })
    }

    fn parse_stream_entry(stream: &str, id: String, map: &HashMap<String, redis::Value>) -> JobMessage {
        let get_str = |k: &str| -> Option<String> {
            map.get(k)
                .and_then(|v| redis::from_redis_value::<String>(v).ok())
        };
        let domain_id = get_str("domain_id")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let url_id = get_str("url_id")
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&v| v > 0);
        let report_id = get_str("report_id")
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&v| v > 0);
        let attempt = get_str("attempt")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let enqueued_at = get_str("enqueued_at")
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(Utc::now);

        JobMessage {
            id,
            stream: stream.to_string(),
            domain_id,
            url_id,
            report_id,
            attempt,
            enqueued_at,
        }
    }
}

#[async_trait]
impl StateBroker for RedisBroker {
    async fn ping(&self) -> Result<()> {
        let mut conn = self.conn.clone();
        let _: String = redis::cmd("PING").query_async(&mut conn).await?;
        Ok(())
    }

    async fn ensure_groups(&self) -> Result<()> {
        let mut conn = self.conn.clone();
        for stream in [STREAM_FETCH, STREAM_ANALYZE, STREAM_RECHECK, STREAM_REPORT] {
            let res: redis::RedisResult<String> = redis::cmd("XGROUP")
                .arg("CREATE")
                .arg(stream)
                .arg(CONSUMER_GROUP)
                .arg("0")
                .arg("MKSTREAM")
                .query_async(&mut conn)
                .await;
            if let Err(e) = res {
                if !e.to_string().contains("BUSYGROUP") {
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    async fn enqueue_job(
        &self,
        stream: &str,
        domain_id: i64,
        url_id: Option<i64>,
        report_id: Option<i64>,
        attempt: i16,
    ) -> Result<String> {
        let mut conn = self.conn.clone();
        let now = Utc::now().to_rfc3339();
        let id: String = redis::cmd("XADD")
            .arg(stream)
            .arg("MAXLEN")
            .arg("~")
            .arg(100_000)
            .arg("*")
            .arg("domain_id")
            .arg(domain_id)
            .arg("url_id")
            .arg(url_id.unwrap_or(0))
            .arg("report_id")
            .arg(report_id.unwrap_or(0))
            .arg("attempt")
            .arg(attempt)
            .arg("enqueued_at")
            .arg(now)
            .query_async(&mut conn)
            .await?;
        Ok(id)
    }

    async fn read_jobs(
        &self,
        stream: &str,
        consumer: &str,
        count: usize,
        block_ms: usize,
    ) -> Result<Vec<JobMessage>> {
        // Use a dedicated multiplexed connection for blocking XREADGROUP so shared ConnectionManager isn't stalled.
        let mut conn = self.client.get_multiplexed_async_connection().await?;
        let opts = redis::streams::StreamReadOptions::default()
            .group(CONSUMER_GROUP, consumer)
            .count(count)
            .block(block_ms);
        let reply: redis::streams::StreamReadReply =
            conn.xread_options(&[stream], &[">"], &opts).await?;
        let mut jobs = Vec::new();
        for key in reply.keys {
            for entry in key.ids {
                jobs.push(Self::parse_stream_entry(stream, entry.id, &entry.map));
            }
        }
        Ok(jobs)
    }

    async fn ack_job(&self, stream: &str, message_id: &str) -> Result<()> {
        let mut conn = self.conn.clone();
        let _: i64 = conn.xack(stream, CONSUMER_GROUP, &[message_id]).await?;
        Ok(())
    }

    async fn autoclaim_stale(
        &self,
        stream: &str,
        consumer: &str,
        min_idle_ms: u64,
        count: usize,
    ) -> Result<Vec<JobMessage>> {
        let mut conn = self.conn.clone();
        let opts = redis::streams::StreamAutoClaimOptions::default().count(count);
        let reply: redis::streams::StreamAutoClaimReply = conn
            .xautoclaim_options(stream, CONSUMER_GROUP, consumer, min_idle_ms, "0-0", opts)
            .await?;
        let jobs = reply
            .claimed
            .into_iter()
            .map(|entry| Self::parse_stream_entry(stream, entry.id, &entry.map))
            .collect();
        Ok(jobs)
    }

    async fn schedule_retry(&self, job: &JobMessage, delay_secs: u64) -> Result<()> {
        let mut conn = self.conn.clone();
        let due_epoch = (Utc::now() + chrono::Duration::seconds(delay_secs as i64)).timestamp();
        let payload = serde_json::json!({
            "stream": job.stream,
            "domain_id": job.domain_id,
            "url_id": job.url_id.unwrap_or(0),
            "report_id": job.report_id.unwrap_or(0),
            "attempt": job.attempt + 1,
            "enqueued_at": Utc::now().to_rfc3339(),
        })
        .to_string();
        let _: i64 = conn.zadd(RETRY_ZSET, payload, due_epoch).await?;
        Ok(())
    }

    async fn move_due_retries(&self, limit: usize) -> Result<usize> {
        let mut conn = self.conn.clone();
        let script = redis::Script::new(LUA_MOVE_DUE_RETRIES);
        let moved: usize = script
            .key(RETRY_ZSET)
            .arg(Utc::now().timestamp())
            .arg(limit)
            .invoke_async(&mut conn)
            .await?;
        Ok(moved)
    }

    async fn queue_stats(&self) -> Result<QueueStats> {
        let mut conn = self.conn.clone();
        let fetch_len: i64 = conn.xlen(STREAM_FETCH).await.unwrap_or(0);
        let analyze_len: i64 = conn.xlen(STREAM_ANALYZE).await.unwrap_or(0);
        let recheck_len: i64 = conn.xlen(STREAM_RECHECK).await.unwrap_or(0);
        let report_len: i64 = conn.xlen(STREAM_REPORT).await.unwrap_or(0);
        let retry_len: i64 = conn.zcard(RETRY_ZSET).await.unwrap_or(0);
        Ok(QueueStats {
            fetch_len,
            analyze_len,
            recheck_len,
            report_len,
            retry_len,
            backend: "redis".into(),
        })
    }

    async fn set_nx_ex(&self, key: &str, value: &str, ttl_secs: u64) -> Result<bool> {
        let mut conn = self.conn.clone();
        let res: Option<String> = redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("NX")
            .arg("EX")
            .arg(ttl_secs)
            .query_async(&mut conn)
            .await?;
        Ok(res.is_some())
    }

    async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<i64> {
        let mut conn = self.conn.clone();
        let val: i64 = conn.incr(key, 1i64).await?;
        if val == 1 {
            let _: bool = conn.expire(key, ttl_secs as i64).await?;
        }
        Ok(val)
    }

    async fn incr_float_with_ttl(&self, key: &str, delta: f64, ttl_secs: u64) -> Result<f64> {
        let mut conn = self.conn.clone();
        let val: f64 = conn.incr(key, delta).await?;
        let _: bool = conn.expire(key, ttl_secs as i64).await?;
        Ok(val)
    }

    async fn get_float(&self, key: &str) -> Result<f64> {
        let mut conn = self.conn.clone();
        let val: Option<f64> = conn.get(key).await?;
        Ok(val.unwrap_or(0.0))
    }

    async fn get_json(&self, key: &str) -> Result<Option<String>> {
        let mut conn = self.conn.clone();
        let val: Option<String> = conn.get(key).await?;
        Ok(val)
    }

    async fn set_json(&self, key: &str, value: &str, ttl_secs: u64) -> Result<()> {
        let mut conn = self.conn.clone();
        let _: () = conn.set_ex(key, value, ttl_secs).await?;
        Ok(())
    }

    async fn del_key(&self, key: &str) -> Result<()> {
        let mut conn = self.conn.clone();
        let _: i64 = conn.del(key).await?;
        Ok(())
    }

    async fn save_session(&self, session_id: &str, user: &SessionUser, ttl_secs: u64) -> Result<()> {
        let key = format!("sess:{session_id}");
        let json = serde_json::to_string(user)?;
        self.set_json(&key, &json, ttl_secs).await
    }

    async fn load_session(&self, session_id: &str) -> Result<Option<SessionUser>> {
        let key = format!("sess:{session_id}");
        match self.get_json(&key).await? {
            Some(raw) => Ok(serde_json::from_str(&raw).ok()),
            None => Ok(None),
        }
    }

    async fn delete_session(&self, session_id: &str) -> Result<()> {
        self.del_key(&format!("sess:{session_id}")).await
    }

    async fn publish_finding(&self, event: &FindingEvent) -> Result<()> {
        let mut conn = self.conn.clone();
        let payload = serde_json::to_string(event)?;
        let _: i64 = conn.publish(PUBSUB_FINDINGS, payload).await?;
        Ok(())
    }

    fn subscribe_findings(&self) -> broadcast::Receiver<FindingEvent> {
        self.findings_tx.subscribe()
    }

    async fn publish_lexicon_reload(&self) -> Result<()> {
        let mut conn = self.conn.clone();
        let _: i64 = conn.publish(PUBSUB_LEXICON_RELOAD, "reload").await?;
        Ok(())
    }

    fn subscribe_lexicon_reload(&self) -> broadcast::Receiver<()> {
        self.lexicon_tx.subscribe()
    }
}

/// In-memory StateBroker used ONLY when REDIS_URL=memory:// (local dev & unit tests).
pub struct MemoryBroker {
    streams: Mutex<HashMap<String, VecDeque<JobMessage>>>,
    retries: Mutex<Vec<(i64, JobMessage)>>,
    kv: Mutex<HashMap<String, (String, DateTime<Utc>)>>,
    findings_tx: broadcast::Sender<FindingEvent>,
    lexicon_tx: broadcast::Sender<()>,
}

impl MemoryBroker {
    pub fn new() -> Self {
        let (findings_tx, _) = broadcast::channel(512);
        let (lexicon_tx, _) = broadcast::channel(32);
        Self {
            streams: Mutex::new(HashMap::new()),
            retries: Mutex::new(Vec::new()),
            kv: Mutex::new(HashMap::new()),
            findings_tx,
            lexicon_tx,
        }
    }
}

impl Default for MemoryBroker {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StateBroker for MemoryBroker {
    async fn ping(&self) -> Result<()> {
        Ok(())
    }

    async fn ensure_groups(&self) -> Result<()> {
        Ok(())
    }

    async fn enqueue_job(
        &self,
        stream: &str,
        domain_id: i64,
        url_id: Option<i64>,
        report_id: Option<i64>,
        attempt: i16,
    ) -> Result<String> {
        let id = format!("{}-0", Utc::now().timestamp_millis());
        let job = JobMessage {
            id: id.clone(),
            stream: stream.to_string(),
            domain_id,
            url_id,
            report_id,
            attempt,
            enqueued_at: Utc::now(),
        };
        let mut guard = self.streams.lock().await;
        guard.entry(stream.to_string()).or_default().push_back(job);
        Ok(id)
    }

    async fn read_jobs(
        &self,
        stream: &str,
        _consumer: &str,
        count: usize,
        block_ms: usize,
    ) -> Result<Vec<JobMessage>> {
        let mut out = Vec::new();
        {
            let mut guard = self.streams.lock().await;
            if let Some(q) = guard.get_mut(stream) {
                for _ in 0..count {
                    if let Some(job) = q.pop_front() {
                        out.push(job);
                    } else {
                        break;
                    }
                }
            }
        }
        if out.is_empty() && block_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis((block_ms as u64).min(500))).await;
        }
        Ok(out)
    }

    async fn ack_job(&self, _stream: &str, _message_id: &str) -> Result<()> {
        Ok(())
    }

    async fn autoclaim_stale(
        &self,
        _stream: &str,
        _consumer: &str,
        _min_idle_ms: u64,
        _count: usize,
    ) -> Result<Vec<JobMessage>> {
        Ok(vec![])
    }

    async fn schedule_retry(&self, job: &JobMessage, delay_secs: u64) -> Result<()> {
        let due = (Utc::now() + chrono::Duration::seconds(delay_secs as i64)).timestamp();
        let mut next = job.clone();
        next.attempt += 1;
        self.retries.lock().await.push((due, next));
        Ok(())
    }

    async fn move_due_retries(&self, limit: usize) -> Result<usize> {
        let now = Utc::now().timestamp();
        let mut retries = self.retries.lock().await;
        let mut due_jobs = Vec::new();
        let mut remaining = Vec::new();
        for (ts, job) in retries.drain(..) {
            if ts <= now && due_jobs.len() < limit {
                due_jobs.push(job);
            } else {
                remaining.push((ts, job));
            }
        }
        *retries = remaining;
        drop(retries);

        let moved = due_jobs.len();
        let mut streams = self.streams.lock().await;
        for job in due_jobs {
            streams.entry(job.stream.clone()).or_default().push_back(job);
        }
        Ok(moved)
    }

    async fn queue_stats(&self) -> Result<QueueStats> {
        let streams = self.streams.lock().await;
        let retries = self.retries.lock().await;
        Ok(QueueStats {
            fetch_len: streams.get(STREAM_FETCH).map(|q| q.len() as i64).unwrap_or(0),
            analyze_len: streams.get(STREAM_ANALYZE).map(|q| q.len() as i64).unwrap_or(0),
            recheck_len: streams.get(STREAM_RECHECK).map(|q| q.len() as i64).unwrap_or(0),
            report_len: streams.get(STREAM_REPORT).map(|q| q.len() as i64).unwrap_or(0),
            retry_len: retries.len() as i64,
            backend: "memory".into(),
        })
    }

    async fn set_nx_ex(&self, key: &str, value: &str, ttl_secs: u64) -> Result<bool> {
        let mut kv = self.kv.lock().await;
        let now = Utc::now();
        if let Some((_, exp)) = kv.get(key) {
            if *exp > now {
                return Ok(false);
            }
        }
        kv.insert(
            key.to_string(),
            (value.to_string(), now + chrono::Duration::seconds(ttl_secs as i64)),
        );
        Ok(true)
    }

    async fn incr_with_ttl(&self, key: &str, ttl_secs: u64) -> Result<i64> {
        let mut kv = self.kv.lock().await;
        let now = Utc::now();
        let cur = kv
            .get(key)
            .filter(|(_, exp)| *exp > now)
            .and_then(|(v, _)| v.parse::<i64>().ok())
            .unwrap_or(0);
        let next = cur + 1;
        let exp = kv
            .get(key)
            .filter(|(_, e)| *e > now)
            .map(|(_, e)| *e)
            .unwrap_or_else(|| now + chrono::Duration::seconds(ttl_secs as i64));
        kv.insert(key.to_string(), (next.to_string(), exp));
        Ok(next)
    }

    async fn incr_float_with_ttl(&self, key: &str, delta: f64, ttl_secs: u64) -> Result<f64> {
        let mut kv = self.kv.lock().await;
        let now = Utc::now();
        let cur = kv
            .get(key)
            .filter(|(_, exp)| *exp > now)
            .and_then(|(v, _)| v.parse::<f64>().ok())
            .unwrap_or(0.0);
        let next = cur + delta;
        kv.insert(
            key.to_string(),
            (next.to_string(), now + chrono::Duration::seconds(ttl_secs as i64)),
        );
        Ok(next)
    }

    async fn get_float(&self, key: &str) -> Result<f64> {
        let kv = self.kv.lock().await;
        let now = Utc::now();
        Ok(kv
            .get(key)
            .filter(|(_, exp)| *exp > now)
            .and_then(|(v, _)| v.parse::<f64>().ok())
            .unwrap_or(0.0))
    }

    async fn get_json(&self, key: &str) -> Result<Option<String>> {
        let kv = self.kv.lock().await;
        let now = Utc::now();
        Ok(kv
            .get(key)
            .filter(|(_, exp)| *exp > now)
            .map(|(v, _)| v.clone()))
    }

    async fn set_json(&self, key: &str, value: &str, ttl_secs: u64) -> Result<()> {
        let mut kv = self.kv.lock().await;
        kv.insert(
            key.to_string(),
            (
                value.to_string(),
                Utc::now() + chrono::Duration::seconds(ttl_secs as i64),
            ),
        );
        Ok(())
    }

    async fn del_key(&self, key: &str) -> Result<()> {
        self.kv.lock().await.remove(key);
        Ok(())
    }

    async fn save_session(&self, session_id: &str, user: &SessionUser, ttl_secs: u64) -> Result<()> {
        let json = serde_json::to_string(user)?;
        self.set_json(&format!("sess:{session_id}"), &json, ttl_secs)
            .await
    }

    async fn load_session(&self, session_id: &str) -> Result<Option<SessionUser>> {
        match self.get_json(&format!("sess:{session_id}")).await? {
            Some(raw) => Ok(serde_json::from_str(&raw).ok()),
            None => Ok(None),
        }
    }

    async fn delete_session(&self, session_id: &str) -> Result<()> {
        self.del_key(&format!("sess:{session_id}")).await
    }

    async fn publish_finding(&self, event: &FindingEvent) -> Result<()> {
        let _ = self.findings_tx.send(event.clone());
        Ok(())
    }

    fn subscribe_findings(&self) -> broadcast::Receiver<FindingEvent> {
        self.findings_tx.subscribe()
    }

    async fn publish_lexicon_reload(&self) -> Result<()> {
        let _ = self.lexicon_tx.send(());
        Ok(())
    }

    fn subscribe_lexicon_reload(&self) -> broadcast::Receiver<()> {
        self.lexicon_tx.subscribe()
    }
}
