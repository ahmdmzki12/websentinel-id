use anyhow::{Context, Result};
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::{DynamicImage, ImageEncoder};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const MAX_SHOT_WIDTH: u32 = 960;
const MAX_SHOT_HEIGHT: u32 = 720;
const JPEG_QUALITY: u8 = 76;

#[derive(Debug, Clone)]
pub struct BrowserCapture {
    pub screenshot_bytes: Option<Vec<u8>>,
    pub screenshot_ext: &'static str,
    pub rendered_html: Option<String>,
}

/// Detect image MIME type from magic bytes so stored PNG, JPEG, or WebP screenshots stream accurately.
pub fn detect_image_mime(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        "image/png"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "image/jpeg"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else {
        "application/octet-stream"
    }
}

/// Downscale and JPEG-compress a raw screenshot PNG in memory so VPS disk usage stays small (~60-160 KB).
pub fn compress_screenshot(raw_png: &[u8]) -> (Vec<u8>, &'static str) {
    let Ok(img) = image::load_from_memory(raw_png) else {
        return (raw_png.to_vec(), "png");
    };

    let resized: DynamicImage = if img.width() > MAX_SHOT_WIDTH || img.height() > MAX_SHOT_HEIGHT {
        img.resize(MAX_SHOT_WIDTH, MAX_SHOT_HEIGHT, FilterType::Triangle)
    } else {
        img
    };

    let rgb = resized.to_rgb8();
    let (w, h) = (rgb.width(), rgb.height());
    let mut out = Vec::new();
    let encoder = JpegEncoder::new_with_quality(&mut out, JPEG_QUALITY);
    if encoder
        .write_image(&rgb, w, h, image::ExtendedColorType::Rgb8)
        .is_ok()
        && !out.is_empty()
        && out.len() < raw_png.len()
    {
        (out, "jpg")
    } else {
        (raw_png.to_vec(), "png")
    }
}

/// Optional headless Chromium capture for SPA rendering and evidence screenshots (FR-3.3).
/// Requires CHROMIUM_BIN to be configured; returns Ok(None) cleanly when not available.
pub async fn capture_with_chromium(
    chromium_bin: Option<&str>,
    url: &str,
) -> Result<Option<BrowserCapture>> {
    capture_with_chromium_viewport(chromium_bin, url, 1440, 900).await
}

/// Headless Chromium capture at an explicit viewport (default 1440x900 for Hackathon 303 dossiers).
pub async fn capture_with_chromium_viewport(
    chromium_bin: Option<&str>,
    url: &str,
    width: u32,
    height: u32,
) -> Result<Option<BrowserCapture>> {
    let Some(bin) = chromium_bin.filter(|b| !b.trim().is_empty()) else {
        return Ok(None);
    };

    let parsed = url::Url::parse(url).context("URL tidak valid untuk capture browser")?;
    let (host, pinned_addr, _ips) = crate::ssrf::resolve_and_validate(&parsed, false)
        .await
        .context("URL diblokir oleh SSRF guard sebelum menjalankan Chromium")?;

    let mut host_rules =
        "MAP localhost 0.0.0.0, MAP *.local 0.0.0.0, MAP *.internal 0.0.0.0".to_string();
    if !host.is_empty() && !host.contains(',') && !host.chars().any(char::is_whitespace) {
        let pinned_ip = match pinned_addr.ip() {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        };
        host_rules.push_str(&format!(", MAP {host} {pinned_ip}"));
    }

    let tmp_dir = std::env::temp_dir().join(format!("ws-shot-{}", uuid::Uuid::new_v4()));
    let profile_dir = tmp_dir.join("profile");
    std::fs::create_dir_all(&profile_dir)?;
    let shot_path: PathBuf = tmp_dir.join("page.png");

    let mut cmd = Command::new(bin);
    cmd.kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .args([
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-crash-reporter",
            "--no-first-run",
            "--no-default-browser-check",
            "--hide-scrollbars",
            "--mute-audio",
            &format!("--host-resolver-rules={host_rules}"),
            &format!("--window-size={width},{height}"),
            "--virtual-time-budget=4500",
        ])
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg(format!("--screenshot={}", shot_path.display()))
        .arg(url);

    let _status_res = tokio::time::timeout(Duration::from_secs(25), cmd.status())
        .await
        .context("chromium screenshot timed out")?
        .context("failed invoking chromium binary")?;

    let (screenshot_bytes, screenshot_ext) = if shot_path.exists() {
        match std::fs::read(&shot_path) {
            Ok(raw) if !raw.is_empty() => {
                let (compressed, ext) = compress_screenshot(&raw);
                (Some(compressed), ext)
            }
            _ => (None, "jpg"),
        }
    } else {
        (None, "jpg")
    };

    let _ = std::fs::remove_dir_all(&tmp_dir);

    Ok(Some(BrowserCapture {
        screenshot_bytes,
        screenshot_ext,
        rendered_html: None,
    }))
}

#[derive(Debug, Clone)]
pub struct DiffbotAnalyzeResult {
    pub title: Option<String>,
    pub text: Option<String>,
}

/// Optional Diffbot Analyze API v3 extraction fallback for JS-heavy/SPA pages.
pub async fn fetch_diffbot_analyze(
    token: Option<&str>,
    target_url: &str,
) -> Result<Option<DiffbotAnalyzeResult>> {
    let Some(tok) = token.filter(|t| !t.trim().is_empty()) else {
        return Ok(None);
    };
    let parsed = url::Url::parse(target_url).context("invalid target URL for Diffbot Analyze")?;
    crate::ssrf::resolve_and_validate(&parsed, false)
        .await
        .context("URL diblokir SSRF guard sebelum Diffbot Analyze")?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;
    let resp = client
        .get("https://api.diffbot.com/v3/analyze")
        .query(&[("token", tok), ("url", target_url)])
        .header("Accept", "application/json")
        .send()
        .await
        .context("Diffbot Analyze request failed")?;

    if !resp.status().is_success() {
        anyhow::bail!("Diffbot Analyze HTTP {}", resp.status().as_u16());
    }

    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    let obj = body
        .get("objects")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first());

    let Some(first) = obj else {
        return Ok(None);
    };
    let title = first
        .get("title")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let text = first
        .get("text")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(Some(DiffbotAnalyzeResult { title, text }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgb};

    #[test]
    fn compresses_large_png_screenshot_into_compact_jpeg() {
        // Synthesize a 1280x900 high-entropy gradient/pattern PNG to simulate a webpage screenshot.
        let img: ImageBuffer<Rgb<u8>, Vec<u8>> = ImageBuffer::from_fn(1280, 900, |x, y| {
            let r = ((x * 3 + y) % 255) as u8;
            let g = ((x ^ y) % 255) as u8;
            let b = ((y * 5 + (x / 2)) % 255) as u8;
            Rgb([r, g, b])
        });
        let dyn_img = DynamicImage::ImageRgb8(img);
        let mut raw_png = Vec::new();
        dyn_img
            .write_to(&mut std::io::Cursor::new(&mut raw_png), image::ImageFormat::Png)
            .unwrap();

        let (compressed, ext) = compress_screenshot(&raw_png);
        assert_eq!(ext, "jpg");
        assert_eq!(detect_image_mime(&compressed), "image/jpeg");
        assert!(
            compressed.len() < raw_png.len(),
            "expected compressed {} < raw {}",
            compressed.len(),
            raw_png.len()
        );
        let decoded = image::load_from_memory(&compressed).unwrap();
        assert!(decoded.width() <= MAX_SHOT_WIDTH);
    }
}
