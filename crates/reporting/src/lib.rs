pub mod hackathon;

use anyhow::Result;
use chrono::{DateTime, FixedOffset, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Stdio;
use utoipa::ToSchema;
use websentinel_core::{
    CloakingSummary, EntityKind, Liveness, Reason, ReportChannel, ReportStatus, Verdict,
    institution_label,
};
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

fn report_status_label_id(status: ReportStatus) -> &'static str {
    match status {
        ReportStatus::Draft => "Draft",
        ReportStatus::Ready => "Siap Kirim",
        ReportStatus::Submitted => "Terkirim",
        ReportStatus::Acknowledged => "Diterima Kanal",
        ReportStatus::Actioned => "Ditindaklanjuti",
        ReportStatus::Rejected => "Ditolak Kanal",
        ReportStatus::Closed => "Selesai",
    }
}

fn liveness_label_id(liveness: Liveness) -> &'static str {
    match liveness {
        Liveness::Unknown => "Belum Diketahui",
        Liveness::Up => "Aktif (Up)",
        Liveness::Down => "Tidak Aktif (Down)",
        Liveness::BlockedSuspected => "Diduga Diblokir",
        Liveness::Moved => "Pindah Domain",
    }
}

fn entity_kind_label_id(kind: EntityKind) -> &'static str {
    match kind {
        EntityKind::BankAccount => "Rekening Bank",
        EntityKind::Ewallet => "Dompet Digital",
        EntityKind::Qris => "QRIS",
        EntityKind::Phone => "Nomor Telepon",
        EntityKind::Whatsapp => "WhatsApp",
        EntityKind::Telegram => "Telegram",
        EntityKind::Email => "Email",
        EntityKind::CryptoAddress => "Dompet Kripto",
        EntityKind::AnalyticsId => "Analytics ID",
        EntityKind::FaviconHash => "Favicon Hash",
        EntityKind::Ip => "Alamat IP",
        EntityKind::Nameserver => "Nameserver",
    }
}

fn verdict_css_class(verdict: Option<Verdict>) -> &'static str {
    match verdict {
        Some(Verdict::Likely) => "badge-likely",
        Some(Verdict::Suspected) => "badge-suspected",
        Some(Verdict::Low) => "badge-low",
        Some(Verdict::Benign) => "badge-benign",
        None => "badge-neutral",
    }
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
    let is_csirt = bundle.report.channel == ReportChannel::CsirtNotice
        || bundle.items.iter().any(|i| i.is_institutional);
    let doc_eyebrow = if is_csirt {
        "WEBSENTINEL ID · NOTIFIKASI INSIDEN KEAMANAN SIBER (CSIRT)"
    } else {
        "WEBSENTINEL ID · BERKAS BUKTI DIGITAL TERVERIFIKASI"
    };

    let max_score = bundle
        .items
        .iter()
        .filter_map(|i| i.risk_score)
        .max()
        .unwrap_or(0);
    let cloaked_count = bundle.items.iter().filter(|i| i.is_cloaked).count();

    let csirt_banner_html = if is_csirt {
        let extra_note = bundle
            .report
            .payload
            .get("rekomendasi_mitigasi")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("<p class='csirt-extra'><strong>Catatan Analis:</strong> {}</p>", esc(s)))
            .unwrap_or_default();
        format!(
            "<section class='csirt-warn'>\
               <div class='csirt-title'>PERHATIAN — JANGAN BLOKIR ROOT DOMAIN INSTITUSI</div>\
               <p>Temuan ini merupakan indikasi injeksi subpath/halaman pada situs resmi institusi. Tindakan yang direkomendasikan bagi tim IT / CSIRT pengelola domain:</p>\
               <ol class='csirt-steps'>\
                 <li><strong>Jangan memblokir root domain</strong> agar layanan publik dan akademik tetap berjalan normal.</li>\
                 <li>Periksa dan hapus file/subpath terinjeksi, aturan <code>.htaccess</code> / Nginx rewrite cloaking, serta plugin/tema CMS rentan.</li>\
                 <li>Lakukan rotasi kredensial admin CMS, database, FTP/SSH, dan audit log akses server.</li>\
                 <li>Ajukan pembersihan cache dan <em>re-crawl</em> melalui Google Search Console setelah pemulihan selesai.</li>\
               </ol>\
               {extra_note}\
             </section>"
        )
    } else {
        String::new()
    };

    // Build payload metadata rows from channel template fields + extra keys
    let mut payload_rows = String::new();
    let mut rendered_keys = std::collections::HashSet::new();
    for field in &tpl.fields {
        rendered_keys.insert(field.key.as_str());
        if let Some(val) = bundle
            .report
            .payload
            .get(&field.key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            payload_rows.push_str(&format!(
                "<tr><th>{}</th><td>{}</td></tr>",
                esc(&field.label),
                esc(val)
            ));
        }
    }
    if let Some(obj) = bundle.report.payload.as_object() {
        for (k, v) in obj {
            if rendered_keys.contains(k.as_str()) {
                continue;
            }
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                payload_rows.push_str(&format!(
                    "<tr><th>{}</th><td>{}</td></tr>",
                    esc(k),
                    esc(s)
                ));
            }
        }
    }
    let ext_ref_row = bundle
        .report
        .external_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|r| format!("<tr><th>Nomor Tiket Kanal</th><td class='mono'>{}</td></tr>", esc(r)))
        .unwrap_or_default();

    // Quick index table rows
    let mut index_rows = String::new();
    for (idx, item) in bundle.items.iter().enumerate() {
        let target = item.url.as_deref().unwrap_or(&item.site_key);
        let mut flags = Vec::new();
        if item.is_cloaked {
            flags.push("Cloaking");
        }
        if item.is_institutional {
            flags.push("Institusi");
        }
        let flag_text = if flags.is_empty() {
            "-".to_string()
        } else {
            flags.join(", ")
        };
        index_rows.push_str(&format!(
            "<tr>\
               <td class='mono num'>{}</td>\
               <td class='mono wrap'>{}</td>\
               <td>{}</td>\
               <td class='mono num'><strong>{}</strong>/100</td>\
               <td>{}</td>\
               <td>{}</td>\
             </tr>",
            idx + 1,
            esc(target),
            esc(item.category.label_id()),
            item.risk_score.unwrap_or(0),
            esc(liveness_label_id(item.liveness)),
            esc(&flag_text)
        ));
    }

    // Detailed per-domain evidence cards
    let mut rows_html = String::new();
    for (idx, item) in bundle.items.iter().enumerate() {
        let mut reasons_li = String::new();
        if let Ok(reasons) = serde_json::from_value::<Vec<Reason>>(item.reasons.clone()) {
            for r in reasons.iter().take(6) {
                let loc_tag = match (r.line_number, r.dom_selector.as_deref(), r.verified_in_snapshot) {
                    (Some(ln), Some(sel), _) => {
                        format!(" <span class='loc'>[Baris #{} · &lt;{}&gt;]</span>", ln, esc(sel))
                    }
                    (Some(ln), None, _) => {
                        format!(" <span class='loc'>[Baris #{}]</span>", ln)
                    }
                    (None, Some(sel), true) => {
                        format!(" <span class='loc'>[{}]</span>", esc(sel))
                    }
                    (_, _, true) => " <span class='loc'>[Terverifikasi Snapshot]</span>".to_string(),
                    _ => String::new(),
                };
                reasons_li.push_str(&format!(
                    "<li><div class='ind-head'><span class='ind-sig'>{}</span> <span class='ind-wt'>+{}</span>{loc_tag}</div><div class='ind-quote'>&ldquo;{}&rdquo;</div></li>",
                    esc(&r.signal),
                    r.weight,
                    esc(&r.excerpt)
                ));
            }
        }
        let reasons_block = if reasons_li.is_empty() {
            String::new()
        } else {
            format!(
                "<div class='sub-label'>Indikator &amp; Kutipan Bukti</div><ul class='ind-list'>{reasons_li}</ul>"
            )
        };

        let cloak_html = if item.is_cloaked {
            if let Some(cs) = item
                .cloaking_summary
                .as_ref()
                .and_then(|v| serde_json::from_value::<CloakingSummary>(v.clone()).ok())
            {
                format!(
                    "<div class='cloak'><strong>Bukti Cloaking (Desktop vs Mobile + Google Referer):</strong> Desktop HTTP {} (skor {}) &rarr; Mobile+Google Ref HTTP {} (skor {}) · SimHash dist: {} · Pemicu: <code>{}</code></div>",
                    cs.desktop_http_status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.desktop_score.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.mobile_http_status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.mobile_score.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    cs.simhash_distance.map(|d| d.to_string()).unwrap_or_else(|| "-".into()),
                    esc(&cs.trigger_reasons.join(", "))
                )
            } else {
                "<div class='cloak'><strong>Bukti Cloaking:</strong> Respons profil Desktop berbeda signifikan dibandingkan Mobile + Google Referer.</div>".to_string()
            }
        } else {
            String::new()
        };

        let inst_tag = item
            .institution_kind
            .as_deref()
            .map(|k| format!(" <span class='inst'>{}</span>", esc(institution_label(k))))
            .unwrap_or_default();

        let verdict_text = item.verdict.map(|v| v.label_id()).unwrap_or("Belum Dinilai");
        let verdict_cls = verdict_css_class(item.verdict);
        let cluster_text = item
            .cluster_id
            .map(|c| format!("#{c}"))
            .unwrap_or_else(|| "-".into());
        let summary_block = item
            .analysis_summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("<p class='analysis-sum'>{}</p>", esc(s)))
            .unwrap_or_default();

        let shot_html = bundle
            .screenshots
            .get(&item.snapshot_id)
            .map(|data_uri| {
                format!(
                    "<figure class='shot'><img src='{data_uri}' alt='Tangkapan layar bukti {}' /><figcaption>Bukti Visual Web · SHA-256: {}</figcaption></figure>",
                    esc(&item.site_key),
                    esc(item.screenshot_sha256_hex.as_deref().unwrap_or("-"))
                )
            })
            .unwrap_or_default();

        rows_html.push_str(&format!(
            "<article class='item'>\
               <div class='card-head'>\
                 <div class='card-title-wrap'>\
                   <span class='card-idx'>#{idx_num}</span>\
                   <span class='card-host'>{host}</span>\
                   {inst_tag}\
                 </div>\
                 <div class='card-badges'>\
                   <span class='badge {verdict_cls}'>{verdict}</span>\
                   <span class='score-pill'>{score}/100</span>\
                 </div>\
               </div>\
               <div class='card-body'>\
                 <table class='kv-table'>\
                   <tr><th>URL Target</th><td class='mono wrap'>{target_url}</td><th>Kategori</th><td>{category}</td></tr>\
                   <tr><th>Liveness</th><td>{liveness}</td><th>Klaster</th><td class='mono'>{cluster}</td></tr>\
                   <tr><th>Ditemukan</th><td class='mono'>{first_seen}</td><th>Shared Host</th><td>{shared}</td></tr>\
                 </table>\
                 {cloak_html}\
                 {summary_block}\
                 <table class='hash-table'>\
                   <tr><th>SHA-256 HTML</th><td>{html_hash}</td></tr>\
                   <tr><th>SHA-256 Teks</th><td>{text_hash}</td></tr>\
                   <tr><th>SHA-256 Screenshot</th><td>{shot_hash}</td></tr>\
                 </table>\
                 {reasons_block}\
                 {shot_html}\
               </div>\
             </article>",
            idx_num = idx + 1,
            host = esc(&item.site_key),
            inst_tag = inst_tag,
            verdict_cls = verdict_cls,
            verdict = esc(verdict_text),
            score = item.risk_score.unwrap_or(0),
            target_url = esc(item.url.as_deref().unwrap_or(&item.site_key)),
            category = esc(item.category.label_id()),
            liveness = esc(liveness_label_id(item.liveness)),
            cluster = esc(&cluster_text),
            first_seen = esc(&format_wib(item.first_seen_at)),
            shared = if item.is_shared_host { "Ya" } else { "Tidak" },
            cloak_html = cloak_html,
            summary_block = summary_block,
            html_hash = esc(item.html_sha256_hex.as_deref().unwrap_or("-")),
            text_hash = esc(item.text_sha256_hex.as_deref().unwrap_or("-")),
            shot_hash = esc(item.screenshot_sha256_hex.as_deref().unwrap_or("Tidak ada")),
            reasons_block = reasons_block,
            shot_html = shot_html
        ));
    }

    let ent_html = if bundle.entities.is_empty() {
        "<tr><td colspan='4' class='empty-cell'>Tidak ada identifier pembayaran atau kontak publik yang terekstrak dari halaman terlampir.</td></tr>".to_string()
    } else {
        let mut s = String::new();
        for e in &bundle.entities {
            s.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class='mono wrap'>{}</td><td class='mono num'>{}</td></tr>",
                esc(entity_kind_label_id(e.kind)),
                if e.provider.trim().is_empty() { "-".into() } else { esc(&e.provider) },
                esc(&e.value),
                e.domain_count
            ));
        }
        s
    };

    format!(
        r#"<!doctype html><html lang="id"><head><meta charset="utf-8"/>
<title>{report_no} — WebSentinel ID</title>
<style>
  @page {{
    size: A4;
    margin: 16mm 15mm 18mm 15mm;
    @bottom-left {{
      content: "WebSentinel ID · {report_no} · Berkas Bukti Digital Terverifikasi";
      font-family: "Segoe UI", Arial, sans-serif;
      font-size: 7.5pt;
      color: #6b7280;
    }}
    @bottom-right {{
      content: "Halaman " counter(page) " dari " counter(pages);
      font-family: "Segoe UI", Arial, sans-serif;
      font-size: 7.5pt;
      color: #6b7280;
    }}
  }}
  * {{ box-sizing: border-box; }}
  html, body {{
    margin: 0;
    padding: 0;
    font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Arial, sans-serif;
    color: #181a1f;
    font-size: 9.5pt;
    line-height: 1.48;
    print-color-adjust: exact;
    -webkit-print-color-adjust: exact;
  }}
  .mono {{ font-family: "Consolas", "SFMono-Regular", Menlo, monospace; font-size: 8.5pt; }}
  .wrap {{ overflow-wrap: anywhere; word-break: break-word; }}
  .num {{ text-align: right; white-space: nowrap; }}

  /* Masthead */
  .masthead {{
    border: 1px solid #d4d0c8;
    border-top: 4px solid #3b5bdb;
    border-radius: 6px;
    background: #faf9f6;
    padding: 14px 16px;
    margin-bottom: 12px;
    break-inside: avoid;
  }}
  .masthead-top {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
  }}
  .eyebrow {{
    font-family: "Consolas", monospace;
    font-size: 7.5pt;
    font-weight: 700;
    letter-spacing: 0.08em;
    color: #3b5bdb;
    margin: 0 0 4px 0;
  }}
  h1 {{
    font-size: 14.5pt;
    line-height: 1.25;
    margin: 0 0 4px 0;
    color: #111318;
    letter-spacing: -0.01em;
  }}
  .subtitle {{
    font-size: 9pt;
    color: #4a505c;
    margin: 0;
  }}
  .doc-badges {{
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 4px;
    flex-shrink: 0;
  }}
  .report-no {{
    font-family: "Consolas", monospace;
    font-size: 9.5pt;
    font-weight: 700;
    color: #1e3a8a;
    background: #eef2ff;
    border: 1px solid #c7d2fe;
    border-radius: 4px;
    padding: 3px 8px;
    white-space: nowrap;
  }}
  .status-pill {{
    font-size: 8pt;
    font-weight: 600;
    color: #374151;
    background: #f3f4f6;
    border: 1px solid #d1d5db;
    border-radius: 4px;
    padding: 2px 7px;
    white-space: nowrap;
  }}

  /* KPI Strip */
  .kpi-strip {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    border: 1px solid #d4d0c8;
    border-radius: 6px;
    overflow: hidden;
    margin-bottom: 12px;
    break-inside: avoid;
  }}
  .kpi-cell {{
    padding: 8px 10px;
    background: #ffffff;
    border-right: 1px solid #e5e2da;
  }}
  .kpi-cell:last-child {{ border-right: none; }}
  .kpi-label {{
    font-size: 7.5pt;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #6b7280;
    margin-bottom: 2px;
  }}
  .kpi-val {{
    font-family: "Consolas", monospace;
    font-size: 12pt;
    font-weight: 700;
    color: #111318;
  }}

  /* Section Headings */
  h2 {{
    font-size: 10.5pt;
    font-weight: 700;
    color: #111318;
    border-bottom: 1.5px solid #d4d0c8;
    padding-bottom: 4px;
    margin: 16px 0 8px 0;
    break-after: avoid;
  }}

  /* Tables */
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 8.8pt;
  }}
  th, td {{
    border: 1px solid #ddd9d0;
    padding: 5px 7px;
    text-align: left;
    vertical-align: top;
  }}
  th {{
    background: #f4f2ed;
    color: #374151;
    font-weight: 600;
  }}
  .meta-table th {{ width: 28%; }}
  .empty-cell {{ text-align: center; color: #6b7280; font-style: italic; padding: 10px; }}

  /* Summary & CSIRT Callout */
  .summary-box {{
    background: #faf9f6;
    border: 1px solid #ddd9d0;
    border-left: 3px solid #3b5bdb;
    border-radius: 4px;
    padding: 9px 12px;
    font-size: 9.3pt;
    break-inside: avoid;
  }}
  .csirt-warn {{
    font-size: 9pt;
    background: #fff7ed;
    border: 1px solid #fdba74;
    border-left: 4px solid #ea580c;
    padding: 10px 12px;
    border-radius: 5px;
    margin: 10px 0 12px 0;
    break-inside: avoid;
  }}
  .csirt-title {{
    font-weight: 700;
    color: #9a3412;
    margin-bottom: 4px;
  }}
  .csirt-warn p {{ margin: 0 0 6px 0; }}
  .csirt-steps {{ margin: 0 0 4px 18px; padding: 0; }}
  .csirt-steps li {{ margin-bottom: 2px; }}
  .csirt-extra {{ margin-top: 6px !important; margin-bottom: 0 !important; color: #7c2d12; }}

  /* Per-domain forensic cards */
  .item {{
    border: 1px solid #d4d0c8;
    border-radius: 6px;
    background: #ffffff;
    margin-bottom: 12px;
    overflow: hidden;
  }}
  .card-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    background: #f4f2ed;
    border-bottom: 1px solid #ddd9d0;
    padding: 7px 10px;
    break-inside: avoid;
    break-after: avoid;
  }}
  .card-title-wrap {{
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    flex-wrap: wrap;
  }}
  .card-idx {{
    font-family: "Consolas", monospace;
    font-size: 8.5pt;
    font-weight: 700;
    color: #4a505c;
  }}
  .card-host {{
    font-family: "Consolas", monospace;
    font-size: 10pt;
    font-weight: 700;
    color: #111318;
    overflow-wrap: anywhere;
  }}
  .inst {{
    font-size: 7.5pt;
    font-weight: 700;
    color: #1d4ed8;
    background: #dbeafe;
    border: 1px solid #bfdbfe;
    border-radius: 3px;
    padding: 1px 5px;
  }}
  .card-badges {{
    display: flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }}
  .badge {{
    font-size: 7.5pt;
    font-weight: 700;
    border-radius: 3px;
    padding: 2px 6px;
    border: 1px solid transparent;
    white-space: nowrap;
  }}
  .badge-likely {{ background: #fef2f2; color: #b91c1c; border-color: #fecaca; }}
  .badge-suspected {{ background: #fffbeb; color: #b45309; border-color: #fde68a; }}
  .badge-low {{ background: #f0fdf4; color: #15803d; border-color: #bbf7d0; }}
  .badge-benign {{ background: #f3f4f6; color: #4b5563; border-color: #d1d5db; }}
  .badge-neutral {{ background: #f3f4f6; color: #4b5563; border-color: #d1d5db; }}
  .score-pill {{
    font-family: "Consolas", monospace;
    font-size: 8.5pt;
    font-weight: 700;
    color: #111318;
    background: #ffffff;
    border: 1px solid #d4d0c8;
    border-radius: 3px;
    padding: 1px 6px;
    white-space: nowrap;
  }}
  .card-body {{
    padding: 9px 10px;
  }}
  .kv-table {{
    margin-bottom: 8px;
    break-inside: avoid;
  }}
  .kv-table th {{ width: 15%; font-size: 8pt; }}
  .kv-table td {{ width: 35%; font-size: 8.5pt; }}
  .cloak {{
    font-size: 8.5pt;
    background: #fef3c7;
    border: 1px solid #fcd34d;
    border-left: 3px solid #d97706;
    padding: 6px 9px;
    border-radius: 4px;
    margin-bottom: 8px;
    break-inside: avoid;
  }}
  .analysis-sum {{
    margin: 0 0 8px 0;
    font-size: 9pt;
    color: #272b33;
  }}
  .hash-table {{
    margin-bottom: 8px;
    break-inside: avoid;
  }}
  .hash-table th {{
    width: 24%;
    font-size: 8pt;
    background: #f8f7f4;
  }}
  .hash-table td {{
    font-family: "Consolas", monospace;
    font-size: 7.8pt;
    color: #272b33;
    overflow-wrap: anywhere;
    word-break: break-all;
  }}
  .sub-label {{
    font-size: 8pt;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #4a505c;
    margin: 6px 0 4px 0;
    break-after: avoid;
  }}
  .ind-list {{
    list-style: none;
    margin: 0 0 8px 0;
    padding: 0;
  }}
  .ind-list li {{
    border: 1px solid #e5e2da;
    background: #faf9f6;
    border-radius: 4px;
    padding: 5px 8px;
    margin-bottom: 4px;
    break-inside: avoid;
  }}
  .ind-head {{
    font-size: 8.3pt;
    margin-bottom: 2px;
  }}
  .ind-sig {{ font-weight: 700; color: #111318; }}
  .ind-wt {{
    font-family: "Consolas", monospace;
    font-size: 7.8pt;
    color: #b45309;
    font-weight: 700;
  }}
  .loc {{
    font-family: "Consolas", monospace;
    font-size: 7.8pt;
    color: #067647;
    font-weight: 700;
  }}
  .ind-quote {{
    font-size: 8.3pt;
    color: #374151;
    font-style: italic;
    overflow-wrap: anywhere;
  }}
  .shot {{
    margin: 8px 0 0 0;
    padding: 8px;
    border: 1px solid #d4d0c8;
    border-radius: 4px;
    background: #faf9f6;
    break-inside: avoid;
  }}
  .shot img {{
    width: 100%;
    max-height: 290px;
    object-fit: contain;
    display: block;
    border-radius: 2px;
    background: #ffffff;
  }}
  .shot figcaption {{
    font-family: "Consolas", monospace;
    font-size: 7.5pt;
    color: #4a505c;
    margin-top: 5px;
    word-break: break-all;
  }}
  .method-box {{
    font-size: 8.5pt;
    color: #4a505c;
    background: #faf9f6;
    border: 1px solid #ddd9d0;
    border-radius: 4px;
    padding: 8px 10px;
    break-inside: avoid;
  }}
</style></head><body>
  <header class="masthead">
    <div class="masthead-top">
      <div>
        <p class="eyebrow">{doc_eyebrow}</p>
        <h1>{title}</h1>
        <p class="subtitle">Kanal: <strong>{channel_name}</strong> ({channel_dest})</p>
      </div>
      <div class="doc-badges">
        <span class="report-no">{report_no}</span>
        <span class="status-pill">Status: {status_label}</span>
      </div>
    </div>
  </header>

  <section class="kpi-strip">
    <div class="kpi-cell"><div class="kpi-label">Total Domain</div><div class="kpi-val">{item_count}</div></div>
    <div class="kpi-cell"><div class="kpi-label">Skor Tertinggi</div><div class="kpi-val">{max_score}/100</div></div>
    <div class="kpi-cell"><div class="kpi-label">Cloaking</div><div class="kpi-val">{cloaked_count}</div></div>
    <div class="kpi-cell"><div class="kpi-label">Entitas Publik</div><div class="kpi-val">{entity_count}</div></div>
  </section>

  {csirt_banner_html}

  <h2>Informasi Berkas &amp; Kanal Pelaporan</h2>
  <table class="meta-table">
    <tbody>
      <tr><th>Nomor Berkas</th><td class="mono">{report_no}</td></tr>
      <tr><th>Waktu Dibuat</th><td class="mono">{generated_at}</td></tr>
      <tr><th>Tujuan Resmi</th><td>{channel_name} — {channel_dest}</td></tr>
      {ext_ref_row}
      {payload_rows}
    </tbody>
  </table>

  <h2>Ringkasan Eksekutif</h2>
  <div class="summary-box">{summary}</div>

  <h2>Indeks Cepat Target ({item_count} situs)</h2>
  <table>
    <thead>
      <tr>
        <th class="num">#</th>
        <th>Domain / URL Target</th>
        <th>Kategori</th>
        <th class="num">Skor</th>
        <th>Liveness</th>
        <th>Tanda Khusus</th>
      </tr>
    </thead>
    <tbody>{index_rows}</tbody>
  </table>

  <h2>Detail Bukti Forensik per Domain ({item_count} berkas)</h2>
  {rows_html}

  <h2>Identifier Publik Terkait ({entity_count} entitas)</h2>
  <table>
    <thead><tr><th>Jenis</th><th>Penyedia</th><th>Nilai</th><th class="num">Domain</th></tr></thead>
    <tbody>{ent_html}</tbody>
  </table>

  <h2>Metodologi &amp; Integritas Bukti</h2>
  <div class="method-box">{methodology_note}</div>
</body></html>"#,
        report_no = esc(&bundle.report.report_no),
        doc_eyebrow = doc_eyebrow,
        title = esc(&bundle.report.title),
        channel_name = esc(&tpl.display_name),
        channel_dest = esc(&tpl.destination),
        status_label = esc(report_status_label_id(bundle.report.status)),
        item_count = bundle.items.len(),
        max_score = max_score,
        cloaked_count = cloaked_count,
        entity_count = bundle.entities.len(),
        csirt_banner_html = csirt_banner_html,
        generated_at = esc(&bundle.generated_at_wib),
        ext_ref_row = ext_ref_row,
        payload_rows = payload_rows,
        summary = esc(&bundle.report.summary),
        index_rows = index_rows,
        rows_html = rows_html,
        ent_html = ent_html,
        methodology_note = esc(&bundle.methodology_note),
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
                        "--disable-extensions",
                        "--disable-crash-reporter",
                        "--no-first-run",
                        "--no-default-browser-check",
                        "--mute-audio",
                        "--no-pdf-header-footer",
                        "--virtual-time-budget=2000",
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

    Ok(build_builtin_a4_pdf(&render_copy_block(bundle), &bundle.report.report_no))
}

#[derive(Clone, Copy)]
enum FallbackLineKind {
    Title,
    Heading,
    Body,
    Indent,
    Blank,
}

/// Structured multi-page A4 PDF 1.4 writer (Helvetica + Helvetica-Bold + Courier) requiring zero external binaries.
pub(crate) fn build_builtin_a4_pdf(text: &str, report_no: &str) -> Vec<u8> {
    let mut lines: Vec<(FallbackLineKind, String)> = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let trimmed = raw.trim_end();
        if trimmed.is_empty() {
            lines.push((FallbackLineKind::Blank, String::new()));
            continue;
        }
        let kind = if idx == 0 {
            FallbackLineKind::Title
        } else if trimmed.ends_with(':')
            && trimmed
                .chars()
                .all(|c| !c.is_ascii_lowercase())
        {
            FallbackLineKind::Heading
        } else if raw.starts_with("   ") {
            FallbackLineKind::Indent
        } else {
            FallbackLineKind::Body
        };
        let max_chars = match kind {
            FallbackLineKind::Title => 68,
            FallbackLineKind::Heading => 78,
            FallbackLineKind::Indent => 86,
            _ => 90,
        };
        for seg in wrap_ascii_line(trimmed, max_chars) {
            lines.push((kind, seg));
        }
    }

    let lines_per_page = 48usize;
    let pages: Vec<&[(FallbackLineKind, String)]> = if lines.is_empty() {
        vec![&[][..]]
    } else {
        lines.chunks(lines_per_page).collect()
    };
    let total_pages = pages.len();

    let mut objects: Vec<Vec<u8>> = Vec::new();
    // 1: Catalog, 2: Pages, 3: Helvetica, 4: Helvetica-Bold, 5: Courier, then pairs of (Page, ContentStream)
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    let mut kids = String::new();
    for idx in 0..total_pages {
        let page_obj_num = 6 + idx * 2;
        kids.push_str(&format!("{page_obj_num} 0 R "));
    }
    objects.push(format!("<< /Type /Pages /Kids [ {kids}] /Count {total_pages} >>").into_bytes());
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec());
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".to_vec());
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>".to_vec());

    for (idx, page_lines) in pages.iter().enumerate() {
        let content_obj_num = 7 + idx * 2;
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {content_obj_num} 0 R >>"
            )
            .into_bytes(),
        );

        let mut stream = String::new();
        // Top accent bar & header rule
        stream.push_str("0.231 0.357 0.859 rg\n42 812 511 3 re f\n");
        stream.push_str("0.15 0.17 0.21 rg\nBT\n/F2 8 Tf\n42 800 Td\n(WEBSENTINEL ID - BERKAS BUKTI DIGITAL) Tj\nET\n");
        stream.push_str(&format!(
            "0.42 0.45 0.50 rg\nBT\n/F3 8 Tf\n450 800 Td\n({}) Tj\nET\n",
            pdf_escape_ascii(report_no)
        ));
        stream.push_str("0.83 0.82 0.78 RG\n0.7 w\n42 793 m 553 793 l S\n");

        let mut y = 775i32;
        for (kind, line) in *page_lines {
            match kind {
                FallbackLineKind::Blank => {
                    y -= 7;
                }
                FallbackLineKind::Title => {
                    let esc_line = pdf_escape_ascii(line);
                    stream.push_str(&format!(
                        "0.07 0.08 0.10 rg\nBT\n/F2 11.5 Tf\n42 {y} Td\n({esc_line}) Tj\nET\n"
                    ));
                    y -= 17;
                }
                FallbackLineKind::Heading => {
                    y -= 4;
                    let esc_line = pdf_escape_ascii(line);
                    stream.push_str(&format!(
                        "0.231 0.357 0.859 rg\nBT\n/F2 9.5 Tf\n42 {y} Td\n({esc_line}) Tj\nET\n"
                    ));
                    let rule_y = y - 3;
                    stream.push_str(&format!(
                        "0.83 0.82 0.78 RG\n0.5 w\n42 {rule_y} m 553 {rule_y} l S\n"
                    ));
                    y -= 15;
                }
                FallbackLineKind::Indent => {
                    let esc_line = pdf_escape_ascii(line.trim_start());
                    stream.push_str(&format!(
                        "0.24 0.27 0.32 rg\nBT\n/F3 8.2 Tf\n54 {y} Td\n({esc_line}) Tj\nET\n"
                    ));
                    y -= 12;
                }
                FallbackLineKind::Body => {
                    let esc_line = pdf_escape_ascii(line);
                    stream.push_str(&format!(
                        "0.11 0.12 0.15 rg\nBT\n/F1 9.2 Tf\n42 {y} Td\n({esc_line}) Tj\nET\n"
                    ));
                    y -= 13;
                }
            }
            if y < 48 {
                break;
            }
        }

        // Footer divider & page numbers
        stream.push_str("0.83 0.82 0.78 RG\n0.5 w\n42 36 m 553 36 l S\n");
        stream.push_str(&format!(
            "0.42 0.45 0.50 rg\nBT\n/F1 8 Tf\n42 24 Td\n(WebSentinel ID - Pengumpulan Pasif Terverifikasi) Tj\nET\n\
             BT\n/F1 8 Tf\n470 24 Td\n(Halaman {} dari {}) Tj\nET\n",
            idx + 1,
            total_pages
        ));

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
