use anyhow::Result;
use chrono::{DateTime, FixedOffset, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Stdio;
use utoipa::ToSchema;
use websentinel_core::{CloakingSummary, Reason, ReportChannel, institution_label};
use websentinel_db::models::{EntityRow, ReportRow};
use websentinel_db::repo::ReportItemDetail;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ChannelFieldSpec {
    pub key: String,
    pub label: String,
    pub required: bool,
    pub placeholder: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ChannelTemplate {
    pub channel: ReportChannel,
    pub display_name: String,
    pub destination: String,
    pub fields: Vec<ChannelFieldSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReportBundle {
    pub report: ReportRow,
    pub items: Vec<ReportItemDetail>,
    pub entities: Vec<EntityRow>,
    pub generated_at_wib: String,
    pub methodology_note: String,
    #[serde(default, skip_serializing)]
    #[schema(ignore)]
    pub screenshots: HashMap<i64, String>,
}

pub fn format_wib(dt: DateTime<Utc>) -> String {
    let wib = FixedOffset::east_opt(7 * 3600).unwrap();
    dt.with_timezone(&wib).format("%d %b %Y %H:%M WIB").to_string()
}

/// Official reporting channel templates and required field specs (FR-6.3).
pub fn channel_template(channel: ReportChannel) -> ChannelTemplate {
    match channel {
        ReportChannel::AduankontenWeb => ChannelTemplate {
            channel,
            display_name: channel.display_name().into(),
            destination: "https://aduankonten.id".into(),
            fields: vec![
                ChannelFieldSpec {
                    key: "pelapor_nama".into(),
                    label: "Nama Pelapor / Instansi".into(),
                    required: true,
                    placeholder: "Tim Analis WebSentinel ID".into(),
                },
                ChannelFieldSpec {
                    key: "pelapor_email".into(),
                    label: "Email Kontak Pelapor".into(),
                    required: true,
                    placeholder: "analis@organisasi.id".into(),
                },
                ChannelFieldSpec {
                    key: "kategori_aduan".into(),
                    label: "Kategori Aduan Konten".into(),
                    required: true,
                    placeholder: "Perjudian / Penipuan".into(),
                },
            ],
        },
        ReportChannel::AduankontenWa => ChannelTemplate {
            channel,
            display_name: channel.display_name().into(),
            destination: "WhatsApp 0811-9224-545".into(),
            fields: vec![
                ChannelFieldSpec {
                    key: "pelapor_nama".into(),
                    label: "Nama Pelapor".into(),
                    required: true,
                    placeholder: "Nama Anda".into(),
                },
                ChannelFieldSpec {
                    key: "ringkasan_tautan".into(),
                    label: "Catatan Tambahan WhatsApp".into(),
                    required: false,
                    placeholder: "Opsional".into(),
                },
            ],
        },
        ReportChannel::StopJudolWa => ChannelTemplate {
            channel,
            display_name: channel.display_name().into(),
            destination: "WhatsApp Chatbot Stop Judi Online 0811-1001-5080".into(),
            fields: vec![
                ChannelFieldSpec {
                    key: "pelapor_nama".into(),
                    label: "Nama Pelapor".into(),
                    required: true,
                    placeholder: "Nama Anda".into(),
                },
                ChannelFieldSpec {
                    key: "kanal_temuan".into(),
                    label: "Jenis Kanal Temuan".into(),
                    required: true,
                    placeholder: "Situs Web".into(),
                },
            ],
        },
        ReportChannel::Aduannomor => ChannelTemplate {
            channel,
            display_name: channel.display_name().into(),
            destination: "https://aduannomor.id".into(),
            fields: vec![
                ChannelFieldSpec {
                    key: "pelapor_nama".into(),
                    label: "Nama Pelapor".into(),
                    required: true,
                    placeholder: "Nama Anda".into(),
                },
                ChannelFieldSpec {
                    key: "nomor_terlapor".into(),
                    label: "Nomor Telepon / WhatsApp Terlapor".into(),
                    required: true,
                    placeholder: "+62812...".into(),
                },
            ],
        },
        ReportChannel::SatgasPasti => ChannelTemplate {
            channel,
            display_name: channel.display_name().into(),
            destination: "Satgas PASTI OJK (waspadainvestasi@ojk.go.id / 157)".into(),
            fields: vec![
                ChannelFieldSpec {
                    key: "pelapor_nama".into(),
                    label: "Nama Pelapor".into(),
                    required: true,
                    placeholder: "Nama Anda".into(),
                },
                ChannelFieldSpec {
                    key: "nama_entitas_diduga".into(),
                    label: "Nama Entitas / Platform Diduga Ilegal".into(),
                    required: true,
                    placeholder: "Nama platform".into(),
                },
            ],
        },
        ReportChannel::CsirtNotice => ChannelTemplate {
            channel,
            display_name: channel.display_name().into(),
            destination: "Gov-CSIRT / ID-SIRTII BSSN / Tim CSIRT Pengelola Domain".into(),
            fields: vec![
                ChannelFieldSpec {
                    key: "pelapor_nama".into(),
                    label: "Nama Pelapor / Tim Peneliti".into(),
                    required: true,
                    placeholder: "Tim Analis WebSentinel ID".into(),
                },
                ChannelFieldSpec {
                    key: "kontak_csirt_tujuan".into(),
                    label: "Kontak CSIRT / Admin IT Tujuan".into(),
                    required: true,
                    placeholder: "csirt@institusi.ac.id / bantuan70@bssn.go.id".into(),
                },
                ChannelFieldSpec {
                    key: "subpath_terinfeksi".into(),
                    label: "Subpath / Direktori Terindikasi Injeksi".into(),
                    required: true,
                    placeholder: "/wp-content/... atau URL lengkap subpath".into(),
                },
                ChannelFieldSpec {
                    key: "rekomendasi_mitigasi".into(),
                    label: "Catatan Mitigasi Tambahan".into(),
                    required: false,
                    placeholder: "Audit CMS/plugin, hapus file injeksi, rotasi kredensial, re-crawl GSC".into(),
                },
            ],
        },
        ReportChannel::Other => ChannelTemplate {
            channel,
            display_name: channel.display_name().into(),
            destination: "Kanal resmi pilihan analis".into(),
            fields: vec![ChannelFieldSpec {
                key: "tujuan_kanal".into(),
                label: "Tujuan Kanal".into(),
                required: true,
                placeholder: "Nama instansi / kanal".into(),
            }],
        },
    }
}

/// Validate required channel fields before transitioning draft -> ready (FR-6.3).
pub fn validate_channel_payload(channel: ReportChannel, payload: &serde_json::Value) -> Vec<String> {
    let spec = channel_template(channel);
    let mut missing = Vec::new();
    for f in spec.fields {
        if f.required {
            let val = payload
                .get(&f.key)
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            if val.is_empty() {
                missing.push(f.label);
            }
        }
    }
    missing
}

/// Build neutral, evidence-backed Indonesian draft summary (FR-6.5).
pub fn build_default_summary(items: &[ReportItemDetail], entities: &[EntityRow]) -> String {
    let count = items.len();
    let inst_count = items.iter().filter(|i| i.is_institutional).count();
    let cloaked_count = items.iter().filter(|i| i.is_cloaked).count();
    let sample_hosts: Vec<String> = items
        .iter()
        .take(5)
        .map(|i| {
            if i.is_shared_host || i.is_institutional {
                i.url.clone().unwrap_or_else(|| i.site_key.clone())
            } else {
                i.site_key.clone()
            }
        })
        .collect();
    let payment_count = entities.iter().filter(|e| e.kind.is_payment()).count();
    if inst_count > 0 {
        let cloak_note = if cloaked_count > 0 {
            format!(" Sebanyak {cloaked_count} URL menunjukkan indikasi cloaking (konten tersembunyi pada akses Desktop, muncul pada Mobile + Google Referer).")
        } else {
            String::new()
        };
        return format!(
            "Notifikasi insiden ini merangkum {count} URL pada domain institusi resmi ({}) yang terindikasi mengalami injeksi subpath/halaman ilegal berdasarkan pengumpulan bukti pasif (HTTP GET halaman publik tanpa autentikasi) dan verifikasi analis manusia.{cloak_note} Mohon TIDAK memblokir root domain institusi; lakukan pembersihan subpath terinjeksi, audit CMS/plugin/.htaccess, rotasi kredensial, serta permintaan re-crawl Google Search Console.",
            sample_hosts.join(", ")
        );
    }
    let cloak_note = if cloaked_count > 0 {
        format!(" Sebanyak {cloaked_count} situs terdeteksi menggunakan teknik cloaking (Desktop vs Mobile + Google Referer).")
    } else {
        String::new()
    };
    format!(
        "Laporan ini merangkum {count} situs web publik yang diduga melanggar ketentuan perundang-undangan ({}) berdasarkan pengumpulan bukti pasif (HTTP GET halaman publik tanpa autentikasi) dan verifikasi analis manusia.{cloak_note} Terdapat {payment_count} identifier pembayaran/kontak yang ditampilkan secara publik pada halaman tersebut untuk membantu penelusuran jejaring terkait.",
        sample_hosts.join(", ")
    )
}

/// Generate copy-ready plain-text block tailored for pasting into official web/WhatsApp/CSIRT channels (FR-6.2).
pub fn render_copy_block(bundle: &ReportBundle) -> String {
    let tpl = channel_template(bundle.report.channel);
    let is_csirt = bundle.report.channel == ReportChannel::CsirtNotice;
    let mut lines = Vec::new();
    if is_csirt {
        lines.push(format!(
            "NOTIFIKASI INSIDEN KEAMANAN SIBER — INDIKASI INJEKSI SUBPATH ({})",
            bundle.report.report_no
        ));
        lines.push("PERHATIAN: JANGAN BLOKIR ROOT DOMAIN INSTITUSI — LAKUKAN PEMBERSIHAN SUBPATH TERINJEKSI".into());
    } else {
        lines.push(format!("LAPORAN ADUAN KONTEN DIDUGA ILEGAL ({})", bundle.report.report_no));
    }
    lines.push(format!("Kanal Tujuan : {} ({})", tpl.display_name, tpl.destination));
    lines.push(format!("Judul        : {}", bundle.report.title));
    lines.push(format!("Waktu Dibuat : {}", bundle.generated_at_wib));
    if is_csirt {
        if let Some(kontak) = bundle
            .report
            .payload
            .get("kontak_csirt_tujuan")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            lines.push(format!("Tujuan CSIRT : {}", kontak.trim()));
        }
        if let Some(subpath) = bundle
            .report
            .payload
            .get("subpath_terinfeksi")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            lines.push(format!("Subpath      : {}", subpath.trim()));
        }
    }
    lines.push(String::new());
    lines.push("RINGKASAN:".into());
    lines.push(bundle.report.summary.clone());
    lines.push(String::new());
    lines.push(if is_csirt {
        "DAFTAR URL / SUBPATH TERINDIKASI INJEKSI:".into()
    } else {
        "DAFTAR URL / DOMAIN TERINDIKASI:".into()
    });
    for (idx, item) in bundle.items.iter().enumerate() {
        let target = item.url.as_deref().unwrap_or(&item.site_key);
        let inst_tag = item
            .institution_kind
            .as_deref()
            .map(|k| format!(" [{}]", institution_label(k)))
            .unwrap_or_default();
        lines.push(format!(
            "{}. {}{} | Kategori: {} | Skor: {}/100 | Ditemukan: {}",
            idx + 1,
            target,
            inst_tag,
            item.category.label_id(),
            item.risk_score.unwrap_or(0),
            format_wib(item.first_seen_at)
        ));
        if item.is_cloaked {
            if let Some(cs) = item
                .cloaking_summary
                .as_ref()
                .and_then(|v| serde_json::from_value::<CloakingSummary>(v.clone()).ok())
            {
                lines.push(format!(
                    "   [CLOAKING TERDETEKSI] Desktop HTTP {} (skor {}) vs Mobile+Google Ref HTTP {} (skor {}) | Pemicu: {}",
                    cs.desktop_http_status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.desktop_score.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.mobile_http_status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.mobile_score.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.trigger_reasons.join(", ")
                ));
            } else {
                lines.push("   [CLOAKING TERDETEKSI] Respons Desktop berbeda signifikan dengan Mobile+Google Referer.".into());
            }
        }
        if let Some(h) = &item.html_sha256_hex {
            lines.push(format!("   SHA-256 HTML: {h}"));
        }
        if let Some(sh) = &item.screenshot_sha256_hex {
            lines.push(format!("   SHA-256 Screenshot: {sh}"));
        }
        if let Ok(reasons) = serde_json::from_value::<Vec<Reason>>(item.reasons.clone()) {
            for r in reasons.iter().take(4) {
                let loc = match (r.line_number, r.dom_selector.as_deref()) {
                    (Some(ln), Some(sel)) => format!(" [Baris #{ln} | <{sel}>]"),
                    (Some(ln), None) => format!(" [Baris #{ln}]"),
                    (None, Some(sel)) => format!(" [{sel}]"),
                    _ => String::new(),
                };
                lines.push(format!("   Indikator{}: {} -> \"{}\"", loc, r.signal, r.excerpt));
            }
        }
    }

    if is_csirt {
        lines.push(String::new());
        lines.push("REKOMENDASI TINDAK LANJUT PENGELOLA IT / CSIRT:".into());
        lines.push("1. JANGAN memblokir root domain institusi agar layanan publik tetap berjalan.".into());
        lines.push("2. Periksa & hapus file/subpath terinjeksi, aturan .htaccess/Nginx rewrite cloaking, serta plugin/tema CMS rentan.".into());
        lines.push("3. Lakukan rotasi kredensial admin CMS, database, FTP/SSH, dan periksa log akses server.".into());
        lines.push("4. Ajukan penghapusan cache & re-crawl melalui Google Search Console setelah pembersihan selesai.".into());
        if let Some(extra) = bundle
            .report
            .payload
            .get("rekomendasi_mitigasi")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            lines.push(format!("Catatan Analis: {}", extra.trim()));
        }
    }

    if !bundle.entities.is_empty() {
        lines.push(String::new());
        lines.push("IDENTIFIER PUBLIK YANG DITAMPILKAN SITUS:".into());
        for e in &bundle.entities {
            let prov = if e.provider.is_empty() {
                String::new()
            } else {
                format!(" ({})", e.provider)
            };
            lines.push(format!("- {:?}{}: {}", e.kind, prov, e.value));
        }
    }

    lines.push(String::new());
    lines.push(format!("METODOLOGI: {}", bundle.methodology_note));
    lines.join("\n")
}

pub fn export_json(bundle: &ReportBundle) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec_pretty(bundle)?)
}

pub fn export_csv(bundle: &ReportBundle) -> Result<Vec<u8>> {
    let mut wtr = csv::Writer::from_writer(Vec::new());
    wtr.write_record([
        "report_no",
        "site_key",
        "url",
        "is_shared_host",
        "category",
        "risk_score",
        "verdict",
        "liveness",
        "cluster_id",
        "first_seen_wib",
        "html_sha256",
        "text_sha256",
        "summary",
    ])?;

    for item in &bundle.items {
        wtr.write_record([
            bundle.report.report_no.as_str(),
            item.site_key.as_str(),
            item.url.as_deref().unwrap_or(""),
            if item.is_shared_host { "true" } else { "false" },
            item.category.label_id(),
            &item.risk_score.unwrap_or(0).to_string(),
            item.verdict.map(|v| v.label_id()).unwrap_or("-"),
            &format!("{:?}", item.liveness),
            &item.cluster_id.map(|c| c.to_string()).unwrap_or_default(),
            &format_wib(item.first_seen_at),
            item.html_sha256_hex.as_deref().unwrap_or(""),
            item.text_sha256_hex.as_deref().unwrap_or(""),
            item.analysis_summary.as_deref().unwrap_or(""),
        ])?;
    }
    wtr.flush()?;
    Ok(wtr.into_inner()?)
}

/// Render clean A4 HTML dossier for Chromium print-to-pdf or printable preview.
pub fn render_report_html(bundle: &ReportBundle) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let tpl = channel_template(bundle.report.channel);
    let is_csirt = bundle.report.channel == ReportChannel::CsirtNotice;
    let doc_heading = if is_csirt {
        format!(
            "Notifikasi Insiden Keamanan Siber (CSIRT) — {}",
            esc(&bundle.report.report_no)
        )
    } else {
        format!(
            "WebSentinel ID - Paket Bukti Laporan {}",
            esc(&bundle.report.report_no)
        )
    };
    let csirt_banner_html = if is_csirt {
        "<div class='csirt-warn'><strong>PERHATIAN — JANGAN BLOKIR ROOT DOMAIN INSTITUSI:</strong> Temuan ini merupakan indikasi injeksi subpath/halaman pada situs resmi institusi. Tindakan yang direkomendasikan adalah <strong>pembersihan subpath terinjeksi</strong>, audit CMS/plugin/.htaccess, rotasi kredensial, dan permintaan re-crawl Google Search Console oleh tim IT / CSIRT pengelola domain.</div>"
    } else {
        ""
    };

    let mut rows_html = String::new();
    for (idx, item) in bundle.items.iter().enumerate() {
        let mut reasons_li = String::new();
        if let Ok(reasons) = serde_json::from_value::<Vec<Reason>>(item.reasons.clone()) {
            for r in reasons.iter().take(6) {
                let loc_tag = match (r.line_number, r.dom_selector.as_deref(), r.verified_in_snapshot) {
                    (Some(ln), Some(sel), _) => {
                        format!(" <span class='loc'>[Terverifikasi HTML Baris #{} · &lt;{}&gt;]</span>", ln, esc(sel))
                    }
                    (Some(ln), None, _) => {
                        format!(" <span class='loc'>[Terverifikasi HTML Baris #{}]</span>", ln)
                    }
                    (None, Some(sel), true) => {
                        format!(" <span class='loc'>[Terverifikasi {}]</span>", esc(sel))
                    }
                    (_, _, true) => " <span class='loc'>[Terverifikasi Snapshot]</span>".to_string(),
                    _ => String::new(),
                };
                reasons_li.push_str(&format!(
                    "<li><strong>{}</strong> (+{}){loc_tag}: &ldquo;{}&rdquo;</li>",
                    esc(&r.signal),
                    r.weight,
                    esc(&r.excerpt)
                ));
            }
        }
        let cloak_html = if item.is_cloaked {
            if let Some(cs) = item
                .cloaking_summary
                .as_ref()
                .and_then(|v| serde_json::from_value::<CloakingSummary>(v.clone()).ok())
            {
                format!(
                    "<p class='cloak'><strong>Bukti Cloaking (Desktop vs Mobile + Google Referer):</strong> Desktop HTTP {} (skor {}) &rarr; Mobile+Google Ref HTTP {} (skor {}) | SimHash dist: {} | Pemicu: {}</p>",
                    cs.desktop_http_status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.desktop_score.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.mobile_http_status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.mobile_score.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.simhash_distance.map(|d| d.to_string()).unwrap_or_else(|| "-".into()),
                    esc(&cs.trigger_reasons.join(", "))
                )
            } else {
                "<p class='cloak'><strong>Bukti Cloaking:</strong> Respons profil Desktop berbeda signifikan dibandingkan Mobile + Google Referer.</p>".to_string()
            }
        } else {
            String::new()
        };
        let inst_tag = item
            .institution_kind
            .as_deref()
            .map(|k| format!(" <span class='inst'>[{}]</span>", esc(institution_label(k))))
            .unwrap_or_default();
        let shot_html = bundle
            .screenshots
            .get(&item.snapshot_id)
            .map(|data_uri| {
                format!(
                    "<figure class='shot'><img src='{data_uri}' alt='Tangkapan layar bukti {}' /><figcaption>Bukti Visual Web (SHA-256: {})</figcaption></figure>",
                    esc(&item.site_key),
                    esc(item.screenshot_sha256_hex.as_deref().unwrap_or("-"))
                )
            })
            .unwrap_or_default();
        rows_html.push_str(&format!(
            "<div class='item'><h3>{}. {}{}</h3>\
             <p class='meta'>URL: {} | Kategori: {} | Skor: {}/100 | Ditemukan: {}</p>\
             {}\
             <p class='hash'>SHA-256 HTML: {}<br/>SHA-256 Teks: {}<br/>SHA-256 Screenshot: {}</p>\
             <p>{}</p>\
             <ul>{}</ul>{}</div>",
            idx + 1,
            esc(&item.site_key),
            inst_tag,
            esc(item.url.as_deref().unwrap_or(&item.site_key)),
            esc(item.category.label_id()),
            item.risk_score.unwrap_or(0),
            esc(&format_wib(item.first_seen_at)),
            cloak_html,
            esc(item.html_sha256_hex.as_deref().unwrap_or("-")),
            esc(item.text_sha256_hex.as_deref().unwrap_or("-")),
            esc(item.screenshot_sha256_hex.as_deref().unwrap_or("Tidak ada")),
            esc(item.analysis_summary.as_deref().unwrap_or("")),
            reasons_li,
            shot_html
        ));
    }

    let mut ent_html = String::new();
    for e in &bundle.entities {
        ent_html.push_str(&format!(
            "<tr><td>{:?}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            e.kind,
            esc(&e.provider),
            esc(&e.value),
            e.domain_count
        ));
    }

    format!(
        r#"<!doctype html><html lang="id"><head><meta charset="utf-8"/>
<title>Laporan {} - WebSentinel ID</title>
<style>
  @page {{ size: A4; margin: 18mm; }}
  body {{ font-family: Arial, sans-serif; color: #181a1f; font-size: 11pt; line-height: 1.45; }}
  h1 {{ font-size: 16pt; margin: 0 0 4px 0; }}
  h2 {{ font-size: 12pt; border-bottom: 1px solid #d4d0c8; padding-bottom: 4px; margin-top: 18px; }}
  .meta {{ color: #4a505c; font-size: 9.5pt; }}
  .hash {{ font-family: monospace; font-size: 8.5pt; background: #f0eee9; padding: 6px 8px; border-radius: 4px; word-break: break-all; }}
  .loc {{ font-family: monospace; font-size: 8.5pt; color: #067647; font-weight: bold; }}
  .inst {{ font-family: monospace; font-size: 8.5pt; color: #1d4ed8; font-weight: bold; }}
  .cloak {{ font-size: 9pt; background: #fef3c7; border-left: 3px solid #d97706; padding: 6px 10px; border-radius: 3px; }}
  .csirt-warn {{ font-size: 9.5pt; background: #fff7ed; border: 1px solid #fdba74; border-left: 4px solid #ea580c; padding: 10px 12px; border-radius: 4px; margin: 12px 0; }}
  .shot {{ margin: 10px 0 0 0; padding: 8px; border: 1px solid #d4d0c8; border-radius: 4px; background: #faf9f6; }}
  .shot img {{ width: 100%; max-height: 360px; object-fit: contain; display: block; border-radius: 2px; }}
  .shot figcaption {{ font-family: monospace; font-size: 8pt; color: #4a505c; margin-top: 6px; word-break: break-all; }}
  .item {{ margin-bottom: 14px; page-break-inside: avoid; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 9.5pt; }}
  th, td {{ border: 1px solid #d4d0c8; padding: 6px; text-align: left; }}
  th {{ background: #f0eee9; }}
</style></head><body>
<h1>{}</h1>
<p class="meta">Kanal: {} ({}) | Status: {:?} | Dibuat: {}</p>
{}
<h2>Ringkasan Eksekutif</h2>
<p>{}</p>
<h2>Daftar Domain &amp; Bukti Terverifikasi ({} domain)</h2>
{}
<h2>Identifier Publik Terkait ({} entitas)</h2>
<table><thead><tr><th>Jenis</th><th>Penyedia</th><th>Nilai</th><th>Jumlah Domain</th></tr></thead><tbody>{}</tbody></table>
<h2>Metodologi &amp; Catatan Hukum</h2>
<p class="meta">{}</p>
</body></html>"#,
        esc(&bundle.report.report_no),
        doc_heading,
        esc(&tpl.display_name),
        esc(&tpl.destination),
        bundle.report.status,
        esc(&bundle.generated_at_wib),
        csirt_banner_html,
        esc(&bundle.report.summary),
        bundle.items.len(),
        rows_html,
        bundle.entities.len(),
        ent_html,
        esc(&bundle.methodology_note)
    )
}

/// Render an A4 PDF: tries headless Chromium print-to-pdf if `chromium_bin` is set,
/// and falls back to a deterministic built-in pure-Rust A4 PDF 1.4 generator so export always succeeds.
pub async fn export_pdf(bundle: &ReportBundle, chromium_bin: Option<&str>) -> Result<Vec<u8>> {
    if let Some(bin) = chromium_bin.filter(|b| !b.trim().is_empty()) {
        let tmp = std::env::temp_dir().join(format!("ws-pdf-{}", uuid::Uuid::new_v4()));
        if std::fs::create_dir_all(&tmp).is_ok() {
            let html_path = tmp.join("report.html");
            let pdf_path = tmp.join("report.pdf");
            if std::fs::write(&html_path, render_report_html(bundle)).is_ok() {
                let mut cmd = tokio::process::Command::new(bin);
                cmd.kill_on_drop(true)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .args([
                        "--headless=new",
                        "--disable-gpu",
                        "--no-sandbox",
                        "--disable-crash-reporter",
                        "--no-first-run",
                        "--no-default-browser-check",
                        &format!("--print-to-pdf={}", pdf_path.display()),
                        &format!("file:///{}", html_path.display().to_string().replace('\\', "/")),
                    ]);
                let status = tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    cmd.status(),
                )
                .await;
                if let Ok(Ok(st)) = status {
                    if st.success() {
                        if let Ok(bytes) = std::fs::read(&pdf_path) {
                            let _ = std::fs::remove_dir_all(&tmp);
                            return Ok(bytes);
                        }
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }

    Ok(build_builtin_a4_pdf(&render_copy_block(bundle)))
}

/// Minimal valid multi-page A4 PDF 1.4 writer (Helvetica / Courier) requiring zero external binaries.
fn build_builtin_a4_pdf(text: &str) -> Vec<u8> {
    let wrapped: Vec<String> = text
        .lines()
        .flat_map(|line| wrap_ascii_line(line, 92))
        .collect();
    let lines_per_page = 52usize;
    let pages: Vec<&[String]> = if wrapped.is_empty() {
        vec![&[][..]]
    } else {
        wrapped.chunks(lines_per_page).collect()
    };

    let mut objects: Vec<Vec<u8>> = Vec::new();
    // 1: Catalog, 2: Pages, 3: Font (Helvetica), then pairs of (Page, ContentStream)
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    let mut kids = String::new();
    for idx in 0..pages.len() {
        let page_obj_num = 4 + idx * 2;
        kids.push_str(&format!("{page_obj_num} 0 R "));
    }
    objects.push(format!("<< /Type /Pages /Kids [ {kids}] /Count {} >>", pages.len()).into_bytes());
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>".to_vec());

    for (idx, page_lines) in pages.iter().enumerate() {
        let content_obj_num = 5 + idx * 2;
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj_num} 0 R >>"
            )
            .into_bytes(),
        );

        let mut stream = String::from("BT\n/F1 9 Tf\n42 800 Td\n14 TL\n");
        for line in *page_lines {
            let escaped = pdf_escape_ascii(line);
            stream.push_str(&format!("({escaped}) Tj\nT*\n"));
        }
        stream.push_str("ET\n");
        let stream_bytes = stream.into_bytes();
        let mut obj = format!("<< /Length {} >>\nstream\n", stream_bytes.len()).into_bytes();
        obj.extend_from_slice(&stream_bytes);
        obj.extend_from_slice(b"endstream");
        objects.push(obj);
    }

    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = vec![0usize];
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(obj);
        out.extend_from_slice(b"\nendobj\n");
    }

    let xref_offset = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for off in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

fn wrap_ascii_line(line: &str, max_len: usize) -> Vec<String> {
    if line.len() <= max_len {
        return vec![line.to_string()];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    for word in line.split_whitespace() {
        if !cur.is_empty() && cur.len() + 1 + word.len() > max_len {
            out.push(cur);
            cur = word.to_string();
        } else {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(word);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn pdf_escape_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let ch = if c.is_ascii() && !c.is_control() { c } else { ' ' };
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use websentinel_core::{Liveness, ReportStatus, ThreatCategory, Verdict};

    #[tokio::test]
    async fn pdf_csv_json_exports_generate_valid_artifacts() {
        let bundle = ReportBundle {
            report: ReportRow {
                id: 1,
                report_no: "WS-2026-000001".into(),
                title: "Laporan Klaster Judi Daring".into(),
                channel: ReportChannel::AduankontenWeb,
                status: ReportStatus::Ready,
                summary: "Diduga situs judi daring.".into(),
                payload: serde_json::json!({
                    "pelapor_nama": "Tim Analis",
                    "pelapor_email": "analis@websentinel.id",
                    "kategori_aduan": "Perjudian"
                }),
                pdf_object_key: None,
                external_ref: None,
                created_by: 1,
                created_at: Utc::now(),
                submitted_at: None,
                closed_at: None,
                item_count: 1,
            },
            items: vec![ReportItemDetail {
                domain_id: 1,
                site_key: "slot88gacor.xyz".into(),
                host_display: "slot88gacor.xyz".into(),
                is_shared_host: false,
                url: Some("https://slot88gacor.xyz/".into()),
                category: ThreatCategory::OnlineGambling,
                risk_score: Some(92),
                verdict: Some(Verdict::Likely),
                liveness: Liveness::Up,
                cluster_id: Some(1),
                snapshot_id: 1,
                analysis_id: 1,
                html_sha256_hex: Some("deadbeef".into()),
                text_sha256_hex: Some("cafebabe".into()),
                screenshot_object_key: None,
                screenshot_sha256_hex: None,
                analysis_summary: Some("Diduga situs slot.".into()),
                reasons: serde_json::json!([]),
                first_seen_at: Utc::now(),
                is_cloaked: false,
                cloaking_summary: None,
                is_institutional: false,
                institution_kind: None,
            }],
            entities: vec![],
            generated_at_wib: format_wib(Utc::now()),
            methodology_note: "Pengambilan pasif HTTP GET halaman publik.".into(),
            screenshots: HashMap::new(),
        };

        assert!(validate_channel_payload(ReportChannel::AduankontenWeb, &bundle.report.payload).is_empty());
        let pdf = export_pdf(&bundle, None).await.unwrap();
        assert!(pdf.starts_with(b"%PDF-1.4"));
        let csv_bytes = export_csv(&bundle).unwrap();
        assert!(String::from_utf8(csv_bytes).unwrap().contains("slot88gacor.xyz"));
        let json_bytes = export_json(&bundle).unwrap();
        assert!(String::from_utf8(json_bytes).unwrap().contains("WS-2026-000001"));
    }

    #[tokio::test]
    async fn csirt_notice_includes_do_not_block_root_and_cloaking_evidence() {
        let cloak = CloakingSummary {
            is_cloaked: true,
            trigger_reasons: vec!["status_flip".into(), "hidden_threat_reveal".into()],
            desktop_snapshot_id: Some(10),
            mobile_snapshot_id: Some(11),
            desktop_http_status: Some(404),
            mobile_http_status: Some(200),
            desktop_final_url: Some("https://kampus.ac.id/wp-content/promo/".into()),
            mobile_final_url: Some("https://kampus.ac.id/wp-content/promo/".into()),
            desktop_score: Some(0),
            mobile_score: Some(82),
            simhash_distance: Some(28),
            checked_at: Utc::now(),
        };
        let bundle = ReportBundle {
            report: ReportRow {
                id: 2,
                report_no: "WS-2026-000002".into(),
                title: "Notifikasi Injeksi Subpath kampus.ac.id".into(),
                channel: ReportChannel::CsirtNotice,
                status: ReportStatus::Ready,
                summary: "Indikasi injeksi subpath pada domain institusi.".into(),
                payload: serde_json::json!({
                    "pelapor_nama": "Tim Analis WebSentinel",
                    "kontak_csirt_tujuan": "csirt@kampus.ac.id",
                    "subpath_terinfeksi": "https://kampus.ac.id/wp-content/promo/"
                }),
                pdf_object_key: None,
                external_ref: None,
                created_by: 1,
                created_at: Utc::now(),
                submitted_at: None,
                closed_at: None,
                item_count: 1,
            },
            items: vec![ReportItemDetail {
                domain_id: 2,
                site_key: "kampus.ac.id".into(),
                host_display: "kampus.ac.id".into(),
                is_shared_host: false,
                url: Some("https://kampus.ac.id/wp-content/promo/".into()),
                category: ThreatCategory::OnlineGambling,
                risk_score: Some(88),
                verdict: Some(Verdict::Likely),
                liveness: Liveness::Up,
                cluster_id: None,
                snapshot_id: 11,
                analysis_id: 2,
                html_sha256_hex: Some("abc123".into()),
                text_sha256_hex: Some("def456".into()),
                screenshot_object_key: None,
                screenshot_sha256_hex: None,
                analysis_summary: Some("Subpath terinjeksi.".into()),
                reasons: serde_json::json!([]),
                first_seen_at: Utc::now(),
                is_cloaked: true,
                cloaking_summary: Some(serde_json::to_value(&cloak).unwrap()),
                is_institutional: true,
                institution_kind: Some("ac.id".into()),
            }],
            entities: vec![],
            generated_at_wib: format_wib(Utc::now()),
            methodology_note: "Pengambilan pasif HTTP GET halaman publik.".into(),
            screenshots: HashMap::new(),
        };

        assert!(validate_channel_payload(ReportChannel::CsirtNotice, &bundle.report.payload).is_empty());
        let copy = render_copy_block(&bundle);
        assert!(copy.contains("JANGAN BLOKIR ROOT DOMAIN INSTITUSI"));
        assert!(copy.contains("CLOAKING TERDETEKSI"));
        assert!(copy.contains("Perguruan Tinggi (.ac.id)"));

        let html = render_report_html(&bundle);
        assert!(html.contains("JANGAN BLOKIR ROOT DOMAIN INSTITUSI"));
        assert!(html.contains("Bukti Cloaking"));

        let pdf = export_pdf(&bundle, None).await.unwrap();
        assert!(pdf.starts_with(b"%PDF-1.4"));
    }
}
