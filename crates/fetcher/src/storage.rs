use anyhow::{Context, Result};
use chrono::Utc;
use hmac::{Hmac, Mac};
use reqwest::Method;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;
use uuid::Uuid;
use websentinel_core::{AppConfig, config::S3Config};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
struct S3Backend {
    client: reqwest::Client,
    cfg: S3Config,
}

#[derive(Debug, Clone)]
pub struct EvidenceStore {
    root: PathBuf,
    s3: Option<S3Backend>,
}

impl EvidenceStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(root.join("html"))?;
        std::fs::create_dir_all(root.join("screenshots"))?;
        std::fs::create_dir_all(root.join("reports"))?;
        Ok(Self { root, s3: None })
    }

    pub fn from_config(cfg: &AppConfig) -> Result<Self> {
        let mut store = Self::new(&cfg.evidence_dir)?;
        if let Some(s3_cfg) = &cfg.s3 {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .context("build S3 HTTP client")?;
            tracing::info!(
                endpoint = %s3_cfg.endpoint,
                bucket = %s3_cfg.bucket,
                screenshots_only = s3_cfg.screenshots_only,
                "Enabled S3-compatible / Cloudflare R2 evidence storage"
            );
            store.s3 = Some(S3Backend {
                client,
                cfg: s3_cfg.clone(),
            });
        }
        Ok(store)
    }

    pub fn sanitize_segment(s: &str) -> String {
        s.chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' })
            .take(64)
            .collect()
    }

    pub fn uses_s3_for_bucket(&self, bucket: &str) -> bool {
        match &self.s3 {
            Some(s3) => !s3.cfg.screenshots_only || bucket == "screenshots",
            None => false,
        }
    }

    pub fn uses_s3_for_key(&self, key: &str) -> bool {
        let top_bucket = key.split('/').next().unwrap_or("");
        self.uses_s3_for_bucket(top_bucket)
    }

    pub fn public_url_for_key(&self, key: &str) -> Option<String> {
        let s3 = self.s3.as_ref()?;
        if !self.uses_s3_for_key(key) {
            return None;
        }
        s3.cfg
            .public_url
            .as_ref()
            .map(|base| format!("{}/{}", base.trim_end_matches('/'), key.trim_start_matches('/')))
    }

    /// Write immutable bytes to S3/R2 (when enabled for `bucket`) or local storage, returning `(key, sha256)`.
    pub async fn put_immutable(
        &self,
        bucket: &str,
        site_key: &str,
        ext: &str,
        bytes: &[u8],
    ) -> Result<(String, Vec<u8>)> {
        let safe_site = Self::sanitize_segment(site_key);
        let key = format!("{bucket}/{safe_site}/{}.{ext}", Uuid::new_v4());
        let sha = sha256_bytes(bytes);

        if self.uses_s3_for_bucket(bucket) {
            let s3 = self.s3.as_ref().expect("checked uses_s3_for_bucket");
            s3.put_object(&key, bytes, content_type_for_ext(ext)).await?;
            return Ok((key, sha));
        }

        let full_path = self.resolve_key(&key)?;
        if let Some(parent) = full_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&full_path)
            .with_context(|| format!("failed creating immutable evidence file {}", full_path.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;

        Ok((key, sha))
    }

    pub async fn read_bytes(&self, key: &str) -> Result<Vec<u8>> {
        let path = self.resolve_key(key)?;
        if self.uses_s3_for_key(key) {
            let s3 = self.s3.as_ref().expect("checked uses_s3_for_key");
            match s3.get_object(key).await? {
                Some(bytes) => return Ok(bytes),
                None if path.exists() => {
                    // Backwards-compatible fallback for snapshots captured locally before enabling R2
                    return std::fs::read(&path)
                        .with_context(|| format!("failed reading fallback evidence key {key}"));
                }
                None => anyhow::bail!("evidence key {key} not found in S3/R2 or local storage"),
            }
        }
        std::fs::read(&path).with_context(|| format!("failed reading evidence key {key}"))
    }

    pub async fn delete_key(&self, key: &str) -> Result<()> {
        let path = self.resolve_key(key)?;
        if self.uses_s3_for_key(key) {
            let s3 = self.s3.as_ref().expect("checked uses_s3_for_key");
            s3.delete_object(key).await?;
        }
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn resolve_key(&self, key: &str) -> Result<PathBuf> {
        if key.contains("..") || key.starts_with('/') || key.starts_with('\\') {
            anyhow::bail!("invalid evidence object key: {key}");
        }
        Ok(self.root.join(key))
    }
}

impl S3Backend {
    async fn put_object(&self, key: &str, body: &[u8], content_type: &str) -> Result<()> {
        let (url, host, canonical_uri) = self.object_target(key)?;
        let (amz_date, payload_hash, auth) =
            self.sign_request("PUT", &host, &canonical_uri, body)?;

        let resp = self
            .client
            .request(Method::PUT, url)
            .header("Host", &host)
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", &payload_hash)
            .header("Authorization", auth)
            .header("Content-Type", content_type)
            .body(body.to_vec())
            .send()
            .await
            .with_context(|| format!("S3 PUT failed for {key}"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            anyhow::bail!("S3 PUT {key} returned {status}: {err_body}");
        }
        Ok(())
    }

    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let (url, host, canonical_uri) = self.object_target(key)?;
        let (amz_date, payload_hash, auth) =
            self.sign_request("GET", &host, &canonical_uri, b"")?;

        let resp = self
            .client
            .request(Method::GET, url)
            .header("Host", &host)
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", &payload_hash)
            .header("Authorization", auth)
            .send()
            .await
            .with_context(|| format!("S3 GET failed for {key}"))?;

        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            anyhow::bail!("S3 GET {key} returned {status}: {err_body}");
        }
        let bytes = resp.bytes().await?.to_vec();
        Ok(Some(bytes))
    }

    async fn delete_object(&self, key: &str) -> Result<()> {
        let (url, host, canonical_uri) = self.object_target(key)?;
        let (amz_date, payload_hash, auth) =
            self.sign_request("DELETE", &host, &canonical_uri, b"")?;

        let resp = self
            .client
            .request(Method::DELETE, url)
            .header("Host", &host)
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", &payload_hash)
            .header("Authorization", auth)
            .send()
            .await
            .with_context(|| format!("S3 DELETE failed for {key}"))?;

        if !resp.status().is_success() && resp.status().as_u16() != 404 {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            anyhow::bail!("S3 DELETE {key} returned {status}: {err_body}");
        }
        Ok(())
    }

    fn object_target(&self, key: &str) -> Result<(String, String, String)> {
        let base = Url::parse(&self.cfg.endpoint)
            .with_context(|| format!("invalid S3_ENDPOINT {}", self.cfg.endpoint))?;
        let host_base = base
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("S3_ENDPOINT missing host"))?;
        let host = match base.port() {
            Some(p) => format!("{host_base}:{p}"),
            None => host_base.to_string(),
        };
        let encoded_bucket = aws_uri_encode(&self.cfg.bucket);
        let encoded_key = key
            .trim_start_matches('/')
            .split('/')
            .map(aws_uri_encode)
            .collect::<Vec<_>>()
            .join("/");
        let base_path = base.path().trim_end_matches('/');
        let canonical_uri = format!("{base_path}/{encoded_bucket}/{encoded_key}");
        let url = format!("{}{}", self.cfg.endpoint.trim_end_matches('/'), canonical_uri);
        Ok((url, host, canonical_uri))
    }

    fn sign_request(
        &self,
        method: &str,
        host: &str,
        canonical_uri: &str,
        payload: &[u8],
    ) -> Result<(String, String, String)> {
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let payload_hash = hex::encode(Sha256::digest(payload));

        let canonical_headers = format!(
            "host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );

        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.cfg.region);
        let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
        let string_to_sign =
            format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

        let k_date = hmac_sha256(format!("AWS4{}", self.cfg.secret_key).as_bytes(), date_stamp.as_bytes())?;
        let k_region = hmac_sha256(&k_date, self.cfg.region.as_bytes())?;
        let k_service = hmac_sha256(&k_region, b"s3")?;
        let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.cfg.access_key
        );
        Ok((amz_date, payload_hash, auth))
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| anyhow::anyhow!("HMAC init failed: {e}"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn sha256_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().to_vec()
}

fn content_type_for_ext(ext: &str) -> &'static str {
    match ext.to_ascii_lowercase().as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        "html" | "htm" => "text/html; charset=utf-8",
        "pdf" => "application/pdf",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
}

fn aws_uri_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.as_bytes() {
        let ch = *b as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header_exists, method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn s3_screenshots_only_uploads_and_reads_via_sigv4_while_html_stays_local() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path_regex(r"^/sentinel/screenshots/example\.test/.*\.jpg$"))
            .and(header_exists("authorization"))
            .and(header_exists("x-amz-date"))
            .and(header_exists("x-amz-content-sha256"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path_regex(r"^/sentinel/screenshots/example\.test/.*\.jpg$"))
            .and(header_exists("authorization"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"jpeg-bytes".to_vec()))
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::default();
        cfg.evidence_dir = dir.path().to_path_buf();
        cfg.s3 = Some(S3Config {
            endpoint: server.uri(),
            bucket: "sentinel".into(),
            region: "auto".into(),
            access_key: "test-ak".into(),
            secret_key: "test-sk".into(),
            public_url: Some("https://cdn.example.test".into()),
            screenshots_only: true,
        });

        let store = EvidenceStore::from_config(&cfg).unwrap();
        let (shot_key, shot_sha) = store
            .put_immutable("screenshots", "example.test", "jpg", b"jpeg-bytes")
            .await
            .unwrap();
        assert!(shot_key.starts_with("screenshots/example.test/"));
        assert_eq!(shot_sha, sha256_bytes(b"jpeg-bytes"));
        assert!(!dir.path().join(&shot_key).exists());
        assert_eq!(
            store.public_url_for_key(&shot_key).as_deref(),
            Some(format!("https://cdn.example.test/{shot_key}").as_str())
        );

        let fetched = store.read_bytes(&shot_key).await.unwrap();
        assert_eq!(fetched, b"jpeg-bytes");

        // HTML remains on local disk when screenshots_only = true
        let (html_key, _) = store
            .put_immutable("html", "example.test", "html", b"<h1>ok</h1>")
            .await
            .unwrap();
        assert!(dir.path().join(&html_key).exists());
        assert_eq!(store.read_bytes(&html_key).await.unwrap(), b"<h1>ok</h1>");
    }
}
