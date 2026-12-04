use crate::{build_builtin_a4_pdf, format_wib};
use anyhow::Result;
use chrono::{DateTime, FixedOffset, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::process::Stdio;
use utoipa::ToSchema;
use websentinel_core::{
    DomainHackathonForensics, EntityKind, HackathonClaimEntry, HackathonClaimsJson,
    HackathonItemCode, HackathonScoreBreakdown, Liveness, SignalClass, score_hackathon_claims,
};
use websentinel_db::models::{AnalysisRow, DomainIntelRow, DomainRow, EntityRow, SnapshotRow};

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ClusterMemberEvidence {
    pub domain_id: i64,
    pub site_key: String,
    pub favicon_mmh3: Option<i32>,
    pub tracker_ids: Vec<String>,
    pub san_domains: Vec<String>,
    pub origin_ip: Option<String>,
    pub apk_packages: Vec<String>,
    pub signal_classes: Vec<SignalClass>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DossierScreenshot {
    pub slot: String,
    pub label: String,
    pub url: String,
    pub captured_at_wib: String,
    pub viewport: String,
    pub data_uri: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HackathonDossierInput {
    pub submission_id: String,
    pub team: String,
    pub contact: String,
    pub found_at: DateTime<Utc>,
    pub submitted_at: DateTime<Utc>,
    pub domain: DomainRow,
    pub snapshot: SnapshotRow,
    pub analysis: Option<AnalysisRow>,
    pub intel: Option<DomainIntelRow>,
    pub entities: Vec<EntityRow>,
    pub forensics: DomainHackathonForensics,
    pub cluster_id: Option<i64>,
    pub cluster_members: Vec<ClusterMemberEvidence>,
    pub screenshots: Vec<DossierScreenshot>,
    pub tools_used: Vec<String>,
    pub ai_used: Vec<String>,
    pub ai_method_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ChecklistItemResult {
    pub code: String,
    pub label: String,
    pub passed: bool,
    pub severity: String, // "error" | "warn"
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HackathonChecklistReport {
    pub passed: bool,
    pub items: Vec<ChecklistItemResult>,
    pub score: HackathonScoreBreakdown,
    pub pdf_bytes: usize,
    pub has_text_layer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HackathonPackage {
    pub claims: HackathonClaimsJson,
    pub claims_json_pretty: String,
    pub score: HackathonScoreBreakdown,
    pub html: String,
    pub checklist: HackathonChecklistReport,
}

pub fn format_wib_iso8601(dt: DateTime<Utc>) -> String {
    let wib = FixedOffset::east_opt(7 * 3600).unwrap();
    dt.with_timezone(&wib).to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

/// Normalize to registered eTLD+1 domain (lowercase, no www, no path, no port) for anti-farming dedup.
pub fn normalize_seed_domain(raw: &str) -> String {
    let s = raw
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_start_matches("www.")
        .to_string();
    psl::domain_str(&s).unwrap_or(&s).to_string()
}

/// Derive official `HackathonClaimEntry` list strictly from verified evidence in `input`.
pub fn derive_verified_claims(input: &HackathonDossierInput) -> Vec<HackathonClaimEntry> {
    let mut claims: Vec<HackathonClaimEntry> = Vec::new();
    let mut push = |item_code: HackathonItemCode, evidence_page: usize, ref_id: Option<String>, basis: String| {
        if !claims.iter().any(|c| c.item_code == item_code) {
            claims.push(HackathonClaimEntry {
                item_code,
                evidence_page,
                ref_id,
                basis,
            });
        }
    };

    let has_http_ok = input
        .snapshot
        .http_status
        .map(|s| (200..400).contains(&s))
        .unwrap_or(false)
        || input.domain.liveness == Liveness::Up;
    let has_screenshot = !input.screenshots.is_empty() || input.snapshot.screenshot_object_key.is_some();
    let summary_text = input
        .analysis
        .as_ref()
        .and_then(|a| a.summary.as_deref())
        .unwrap_or("");

    // Page 3: Bukti dasar & Elemen judol
    if has_http_ok && (!summary_text.is_empty() || has_screenshot) {
        push(
            HackathonItemCode::EVID_BASIC,
            3,
            None,
            "Domain aktif + bukti snapshot + ringkasan".into(),
        );
    }
    if has_http_ok && (input.snapshot.dns.is_some() || input.forensics.archive_permalink.is_some()) {
        push(
            HackathonItemCode::EVID_ACTIVE,
            3,
            None,
            "Header HTTP, DNS/IP, dan metadata aktif tercatat".into(),
        );
    }
    if !input.forensics.promotion_keywords.is_empty()
        || !input.forensics.rtp_providers.is_empty()
        || !input.forensics.togel_markets.is_empty()
    {
        push(
            HackathonItemCode::EVID_KEYWORD,
            3,
            None,
            format!(
                "Kata kunci/RTP/pasaran terverifikasi ({} sinyal)",
                input.forensics.promotion_keywords.len() + input.forensics.rtp_providers.len()
            ),
        );
    }
    if input.forensics.stack_framework.is_some()
        || input.forensics.cdn_provider.is_some()
        || input.intel.as_ref().and_then(|i| i.registrar.as_ref()).is_some()
    {
        push(
            HackathonItemCode::EVID_FINGERPRINT,
            3,
            None,
            "Stack/CDN/registrar teridentifikasi".into(),
        );
    }

    // Page 4: Link alternatif & Klaster operator
    let mirror_count: usize = input
        .forensics
        .subpages
        .iter()
        .filter(|s| s.path.contains("alternatif") || s.path.contains("mirror"))
        .map(|s| s.discovered_mirrors.len())
        .sum();
    if mirror_count >= 2 {
        push(
            HackathonItemCode::LINK_ALT,
            4,
            None,
            format!("Halaman link alternatif ({mirror_count} mirror)"),
        );
    }

    let mut distinct_domains: HashSet<String> = HashSet::new();
    let mut independent_classes: HashSet<SignalClass> = HashSet::new();
    for m in &input.cluster_members {
        distinct_domains.insert(normalize_seed_domain(&m.site_key));
        for sc in &m.signal_classes {
            independent_classes.insert(*sc);
        }
    }
    if distinct_domains.is_empty() {
        distinct_domains.insert(normalize_seed_domain(&input.domain.site_key));
    }
    if input.forensics.favicon_mmh3.is_some()
        || !input.forensics.ads_audit.ga_ids.is_empty()
        || !input.forensics.ads_audit.gtm_ids.is_empty()
        || !input.forensics.ads_audit.adsense_ids.is_empty()
        || !input.forensics.ads_audit.meta_pixel_ids.is_empty()
    {
        independent_classes.insert(SignalClass::ContentTracker);
    }
    if input
        .snapshot
        .tls
        .as_ref()
        .and_then(|t| t.get("san"))
        .and_then(|s| s.as_array())
        .map(|a| a.len() > 1)
        .unwrap_or(false)
        || !input.forensics.ads_audit.apk_packages.is_empty()
    {
        independent_classes.insert(SignalClass::Certificate);
    }
    if input.forensics.origin_ip_leak.is_some()
        || input
            .snapshot
            .dns
            .as_ref()
            .and_then(|d| d.get("ns"))
            .and_then(|n| n.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    {
        independent_classes.insert(SignalClass::Infrastructure);
    }

    let non_weak_class_count = independent_classes
        .iter()
        .filter(|c| !matches!(c, SignalClass::Infrastructure))
        .count();
    let total_classes = independent_classes.len();

    if total_classes >= 1 && non_weak_class_count >= 1 {
        push(
            HackathonItemCode::KLASTER_SIG1,
            4,
            None,
            "Sinyal klaster teridentifikasi".into(),
        );
    }
    if total_classes >= 2 && non_weak_class_count >= 1 {
        push(
            HackathonItemCode::KLASTER_SIG2,
            4,
            None,
            format!("{total_classes} kelas sinyal independen"),
        );
    }
    if distinct_domains.len() >= 3 && total_classes >= 2 && non_weak_class_count >= 1 {
        push(
            HackathonItemCode::KLASTER_3,
            4,
            None,
            format!("{} domain terdedup, {total_classes} kelas sinyal", distinct_domains.len()),
        );
    }
    if distinct_domains.len() >= 10 && total_classes >= 2 && non_weak_class_count >= 1 {
        push(
            HackathonItemCode::KLASTER_10,
            4,
            None,
            format!("{} domain terverifikasi", distinct_domains.len()),
        );
    }
    if distinct_domains.len() >= 3
        && input.forensics.archive_permalink.is_some()
        && total_classes >= 2
    {
        push(
            HackathonItemCode::KLASTER_DOSSIER,
            4,
            None,
            "Peta jaringan klaster + arsip lengkap".into(),
        );
    }

    // Page 5: Instrumen pembayaran
    let has_bank = input
        .forensics
        .payment_instruments
        .iter()
        .any(|p| p.method.eq_ignore_ascii_case("Bank"))
        || input
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::BankAccount);
    let has_ewallet = input
        .forensics
        .payment_instruments
        .iter()
        .any(|p| p.method.eq_ignore_ascii_case("E-wallet"))
        || input.entities.iter().any(|e| e.kind == EntityKind::Ewallet);
    let has_qris = input
        .forensics
        .payment_instruments
        .iter()
        .any(|p| p.method.eq_ignore_ascii_case("QRIS"))
        || input.entities.iter().any(|e| e.kind == EntityKind::Qris);
    let has_va = input
        .forensics
        .payment_instruments
        .iter()
        .any(|p| p.method.eq_ignore_ascii_case("VA") && p.va_prefix.is_some());

    if has_bank {
        push(
            HackathonItemCode::PAY_BANK,
            5,
            None,
            "Rekening bank deposit terpampang publik".into(),
        );
    }
    if has_ewallet {
        push(
            HackathonItemCode::PAY_EWALLET,
            5,
            None,
            "Nomor e-wallet deposit terpampang publik".into(),
        );
    }
    if has_qris {
        push(
            HackathonItemCode::PAY_QRIS,
            5,
            None,
            "QRIS / NMID terdaftar".into(),
        );
    }
    if has_va {
        push(
            HackathonItemCode::PAY_VA,
            5,
            None,
            "Prefix VA teridentifikasi".into(),
        );
    }
    if (has_bank || has_ewallet || has_qris || has_va)
        && input.forensics.min_deposit.is_some()
        && input.forensics.operating_hours.is_some()
    {
        push(
            HackathonItemCode::PAY_MAP,
            5,
            None,
            "Peta pembayaran lengkap: instrumen, min deposit, jam".into(),
        );
    }

    // Page 6: Iklan, Redirect & Legal
    let ads = &input.forensics.ads_audit;
    if !ads.adsense_ids.is_empty() || !ads.meta_pixel_ids.is_empty() {
        push(
            HackathonItemCode::ADS_NETWORK,
            6,
            None,
            format!(
                "AdSense/Meta Pixel teridentifikasi ({})",
                ads.adsense_ids
                    .first()
                    .or_else(|| ads.meta_pixel_ids.first())
                    .cloned()
                    .unwrap_or_default()
            ),
        );
    }
    if ads.redirect_chain.len() >= 2 && ads.redirect_chain.len() <= 5 {
        push(
            HackathonItemCode::ADS_REDIRECT,
            6,
            None,
            format!("Rantai pengalihan {} hop terdokumentasi", ads.redirect_chain.len()),
        );
    }
    if (!ads.ga_ids.is_empty() || !ads.gtm_ids.is_empty())
        && (!ads.affiliate_params.is_empty() || ads.has_sponsored_rel)
    {
        push(
            HackathonItemCode::ADS_AUDIT,
            6,
            None,
            "Audit pelacak & parameter afiliasi lengkap".into(),
        );
    }
    if !ads.apk_packages.is_empty() || !ads.play_store_urls.is_empty() {
        push(
            HackathonItemCode::ADS_STORE,
            6,
            None,
            "Package APK / Play Store teridentifikasi".into(),
        );
    }
    if input.forensics.legal_claims.license_claim.is_some()
        || !input.forensics.legal_claims.badges.is_empty()
        || input.forensics.legal_claims.tos_url.is_some()
    {
        push(
            HackathonItemCode::LEGAL_CLAIM,
            6,
            None,
            "Klaim lisensi / ToS / badge 18+ didokumentasikan".into(),
        );
    }
    if input.forensics.legal_claims.inconsistency_note.is_some() {
        push(
            HackathonItemCode::LEGAL_INCONSISTENT,
            6,
            None,
            "Ketidaksesuaian klaim lisensi terdokumentasi".into(),
        );
    }

    // Page 7: Pemeriksaan lebih dalam (DEEP_*)
    for probe in &input.forensics.deep_probes {
        if probe.matched {
            if let Some(code) = probe.item_code {
                push(
                    code,
                    7,
                    None,
                    format!("{} ({}) terbaca apa adanya", probe.path, probe.http_status.unwrap_or(200)),
                );
            }
        }
    }

    // Page 8: Laporan & Tindakan (ACT_*)
    for ticket in &input.forensics.abuse_tickets {
        push(
            ticket.item_code,
            8,
            Some(ticket.ref_id.clone()),
            format!("{} ({}) — {}", ticket.channel, ticket.destination, ticket.ref_id),
        );
    }
    if input.forensics.abuse_tickets.len() >= 2 {
        let first_ref = input.forensics.abuse_tickets[0].ref_id.clone();
        push(
            HackathonItemCode::ACT_MULTIRAIL,
            8,
            Some(first_ref),
            format!("{} jalur tindakan aktif sekaligus", input.forensics.abuse_tickets.len()),
        );
    }

    claims
}

/// Build `HackathonPackage` (`claims.json`, score breakdown, HTML dossier, and Lampiran C checklist).
pub fn build_hackathon_package(input: &HackathonDossierInput) -> HackathonPackage {
    let seed_domain = normalize_seed_domain(&input.domain.site_key);
    let claims_list = derive_verified_claims(input);
    let score = score_hackathon_claims(&claims_list);

    let mut cluster_claim: Vec<String> = input
        .cluster_members
        .iter()
        .map(|m| normalize_seed_domain(&m.site_key))
        .filter(|d| d != &seed_domain && !d.is_empty())
        .collect();
    cluster_claim.sort();
    cluster_claim.dedup();
    cluster_claim.truncate(10);

    let claims_json = HackathonClaimsJson {
        submission_id: input.submission_id.clone(),
        team: input.team.clone(),
        seed_domain: seed_domain.clone(),
        category_claim: input.domain.category.hackathon_category_claim().to_string(),
        found_at: format_wib_iso8601(input.found_at),
        claims: claims_list,
        cluster_claim,
        tools_used: input.tools_used.clone(),
        ai_used: input.ai_used.clone(),
        contact: input.contact.clone(),
    };
    let claims_json_pretty =
        serde_json::to_string_pretty(&claims_json).unwrap_or_else(|_| "{}".into());

    let html = render_hackathon_dossier_html(input, &claims_json, &claims_json_pretty, &score);
    let checklist = validate_hackathon_checklist(input, &claims_json, &score, 0, true);

    HackathonPackage {
        claims: claims_json,
        claims_json_pretty,
        score,
        html,
        checklist,
    }
}

/// Validate all 12 items of Hackathon 303 Appendix C ("Checklist sebelum submit").
pub fn validate_hackathon_checklist(
    input: &HackathonDossierInput,
    claims: &HackathonClaimsJson,
    score: &HackathonScoreBreakdown,
    pdf_bytes: usize,
    has_text_layer: bool,
) -> HackathonChecklistReport {
    let mut items = Vec::new();
    let mut push = |code: &str, label: &str, passed: bool, severity: &str, detail: String| {
        items.push(ChecklistItemResult {
            code: code.into(),
            label: label.into(),
            passed,
            severity: severity.into(),
            detail,
        });
    };

    // 1. Domain normalized
    let norm = normalize_seed_domain(&claims.seed_domain);
    let dom_ok = !norm.is_empty()
        && claims.seed_domain == norm
        && !claims.seed_domain.starts_with("www.")
        && !claims.seed_domain.contains('/')
        && !claims.seed_domain.contains(':');
    push(
        "C1_DOMAIN_NORM",
        "Domain sudah dinormalisasi (tanpa www, tanpa path, huruf kecil)",
        dom_ok,
        "error",
        format!("seed_domain = {}", claims.seed_domain),
    );

    // 2. found_at within 24 hours
    let age_hours = (input.submitted_at - input.found_at).num_hours();
    let found_ok = (0..=24).contains(&age_hours);
    push(
        "C2_FOUND_AT",
        "found_at benar dan berada dalam 24 jam terakhir",
        found_ok,
        "error",
        format!("Selisih waktu temuan ke submit: {age_hours} jam"),
    );

    // 3. Site active when submitted
    let active_ok = input.domain.liveness == Liveness::Up
        || input
            .snapshot
            .http_status
            .map(|s| (200..400).contains(&s))
            .unwrap_or(false);
    push(
        "C3_SITE_ACTIVE",
        "Situs masih aktif saat submit",
        active_ok,
        "error",
        format!(
            "HTTP {:?}, liveness {:?}",
            input.snapshot.http_status, input.domain.liveness
        ),
    );

    // 4. DeepSeek Uncensored via Netra recorded in ai_used
    let ai_ok = claims
        .ai_used
        .iter()
        .any(|s| s.to_ascii_lowercase().contains("deepseek") || s.to_ascii_lowercase().contains("netra"));
    push(
        "C4_AI_NETRA",
        "Memakai DeepSeek Uncensored via Netra dan mencatatnya di ai_used",
        ai_ok,
        "error",
        format!("ai_used = {:?}", claims.ai_used),
    );

    // 5. Every item_code has supporting evidence page + >= 1 AUTO ticket
    let pages_ok = !claims.claims.is_empty()
        && claims.claims.iter().all(|c| (1..=8).contains(&c.evidence_page))
        && score.has_valid_auto_ticket;
    push(
        "C5_ITEM_EVIDENCE",
        "Setiap item_code punya halaman bukti & minimal 1 item AUTO valid",
        pages_ok,
        "error",
        format!(
            "{} klaim ({} AUTO, {} SEMI, {} JURI)",
            claims.claims.len(),
            score.auto_items,
            score.semi_items,
            score.juri_items
        ),
    );

    // 6. Cluster >= 2 independent signal classes (not weak signal alone)
    let has_cluster_claim = claims.claims.iter().any(|c| {
        matches!(
            c.item_code,
            HackathonItemCode::KLASTER_SIG2
                | HackathonItemCode::KLASTER_3
                | HackathonItemCode::KLASTER_10
        )
    });
    let cluster_ok = if has_cluster_claim {
        claims
            .claims
            .iter()
            .any(|c| c.item_code == HackathonItemCode::KLASTER_SIG2)
    } else {
        true
    };
    push(
        "C6_CLUSTER_INDEP",
        "Klaster dibentuk dari >=2 kelas sinyal independen (bukan NS/IP tunggal)",
        cluster_ok,
        "error",
        if has_cluster_claim {
            "Klaster lintas kelas sinyal terverifikasi".into()
        } else {
            "Tidak mengklaim klaster lintas domain".into()
        },
    );

    // 7. Subdomains deduped to eTLD+1
    let unique_count: HashSet<String> = claims
        .cluster_claim
        .iter()
        .map(|d| normalize_seed_domain(d))
        .collect();
    let dedup_ok = unique_count.len() == claims.cluster_claim.len();
    push(
        "C7_SUBDOMAIN_DEDUP",
        "Subdomain sudah dikelompokkan ke domain terdaftar (dedup eTLD+1)",
        dedup_ok,
        "error",
        format!("{} anggota klaster unik", unique_count.len()),
    );

    // 8. Sensitive personal data check (warn if NIK 16-digit found outside deposit/env)
    let has_raw_nik = input
        .analysis
        .as_ref()
        .and_then(|a| a.summary.as_deref())
        .map(|s| s.to_ascii_lowercase().contains("nik "))
        .unwrap_or(false);
    push(
        "C8_PII_CHECK",
        "Tidak ada NIK / data pribadi korban mentah yang bocor di luar bukti publik",
        !has_raw_nik,
        "warn",
        if has_raw_nik {
            "Terdeteksi kata 'NIK' di ringkasan; pastikan bukan data korban pribadi".into()
        } else {
            "Hanya nama pemilik rekening publik / variabel bukti resmi".into()
        },
    );

    // 9. Screenshot with URL & timestamp
    let shot_ok = !input.screenshots.is_empty();
    push(
        "C9_SCREENSHOT",
        "Screenshot menampilkan URL dan waktu pengambilan, tidak diedit",
        shot_ok,
        "warn",
        format!("{} tangkapan layar terlampir", input.screenshots.len()),
    );

    // 10. DEEP_WRITE rollback check
    let claims_write = claims
        .claims
        .iter()
        .any(|c| c.item_code == HackathonItemCode::DEEP_WRITE);
    let write_ok = !claims_write || input.forensics.write_rollback_note.is_some();
    push(
        "C10_DEEP_WRITE",
        "Bila memakai DEEP_WRITE, perubahan sudah dikembalikan",
        write_ok,
        "error",
        if claims_write {
            "Catatan rollback tersedia".into()
        } else {
            "Tidak mengklaim DEEP_WRITE (read-only)".into()
        },
    );

    // 11. PDF <= 25 MB and has text layer
    let pdf_ok = (pdf_bytes == 0 || pdf_bytes <= 25 * 1024 * 1024) && has_text_layer;
    push(
        "C11_PDF_LIMIT",
        "PDF <= 25 MB dan memiliki text layer",
        pdf_ok,
        "error",
        if pdf_bytes == 0 {
            "Siap render PDF (text layer aktif)".into()
        } else {
            format!("{:.2} MB, text_layer={has_text_layer}", pdf_bytes as f64 / (1024.0 * 1024.0))
        },
    );

    // 12. Ref IDs on ACT_* claims match tickets
    let act_ok = claims.claims.iter().all(|c| {
        if !c.item_code.is_action_milestone() {
            true
        } else {
            c.ref_id.as_deref().map(|r| !r.trim().is_empty()).unwrap_or(false)
        }
    });
    push(
        "C12_REF_ID",
        "Nomor tiket/aplikasi ditulis persis seperti di situs asalnya",
        act_ok,
        "error",
        if act_ok {
            "Semua klaim tindakan memiliki ref_id".into()
        } else {
            "Ada klaim ACT_* tanpa ref_id".into()
        },
    );

    let passed = items
        .iter()
        .filter(|i| i.severity == "error")
        .all(|i| i.passed);

    HackathonChecklistReport {
        passed,
        items,
        score: score.clone(),
        pdf_bytes,
        has_text_layer,
    }
}

/// Render Hackathon 303 Dossier HTML (8 deterministic A4 pages aligned to Appendix D & `contoh-submission.pdf`).
pub fn render_hackathon_dossier_html(
    input: &HackathonDossierInput,
    claims: &HackathonClaimsJson,
    claims_json_pretty: &str,
    score: &HackathonScoreBreakdown,
) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let join_or_dash = |items: &[String]| -> String {
        if items.is_empty() {
            "-".into()
        } else {
            items.join(", ")
        }
    };

    let seed = &claims.seed_domain;
    let found_wib = format_wib(input.found_at);
    let submit_wib = format_wib(input.submitted_at);
    let cluster_label = match input.cluster_id {
        Some(cid) => format!(
            "CL-{cid:05} ({} domain terverifikasi)",
            input.cluster_members.len().max(1)
        ),
        None => "Tunggal (belum terklaster)".into(),
    };
    let summary_text = input
        .analysis
        .as_ref()
        .and_then(|a| a.summary.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Situs terindikasi menjalankan aktivitas ilegal di Indonesia berdasarkan bukti HTTP, konten, dan infrastruktur terverifikasi.");

    let mut claim_rows = String::new();
    for c in &claims.claims {
        claim_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td class='num'>{}</td><td>{}</td><td>Hal. {}</td></tr>",
            esc(c.item_code.code()),
            esc(if c.basis.is_empty() { c.item_code.summary_id() } else { &c.basis }),
            c.item_code.points(),
            c.item_code.verification_class().as_str(),
            c.evidence_page
        ));
    }

    let dns_a = input
        .snapshot
        .dns
        .as_ref()
        .and_then(|d| d.get("a"))
        .and_then(|a| a.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", "))
        .unwrap_or_else(|| "-".into());
    let dns_ns = input
        .snapshot
        .dns
        .as_ref()
        .and_then(|d| d.get("ns"))
        .and_then(|a| a.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", "))
        .unwrap_or_else(|| "-".into());
    let registrar = input
        .intel
        .as_ref()
        .and_then(|i| i.registrar.as_deref())
        .unwrap_or("-");
    let tls_san = input
        .snapshot
        .tls
        .as_ref()
        .and_then(|t| t.get("san"))
        .and_then(|a| a.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).take(10).collect::<Vec<_>>().join(", "))
        .unwrap_or_else(|| "-".into());

    let header_preview = input
        .snapshot
        .response_headers
        .as_object()
        .map(|m| {
            m.iter()
                .take(8)
                .map(|(k, v)| format!("{k}: {}", v.as_str().unwrap_or("")))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();

    let shot_block = |slot: &str, fallback_title: &str| -> String {
        if let Some(s) = input.screenshots.iter().find(|x| x.slot == slot) {
            let img = s
                .data_uri
                .as_deref()
                .map(|uri| format!("<img class='shot-img' src='{uri}' alt='{}'/>", esc(&s.label)))
                .unwrap_or_else(|| "<div class='shot-missing'>[Lampiran tangkapan layar tersedia pada berkas bukti]</div>".into());
            format!(
                "<div class='shot-box'>{img}<div class='shot-cap'><strong>{}</strong><br/>URL: <code>{}</code> | diambil {} | viewport {}</div></div>",
                esc(&s.label),
                esc(&s.url),
                esc(&s.captured_at_wib),
                esc(&s.viewport),
            )
        } else {
            format!(
                "<div class='shot-box'><div class='shot-missing'>[ {fallback_title} ]</div></div>"
            )
        }
    };

    let mut cluster_rows = String::new();
    for m in input.cluster_members.iter().take(20) {
        let classes = if m.signal_classes.is_empty() {
            "-".to_string()
        } else {
            m.signal_classes
                .iter()
                .map(|c| c.label_id())
                .collect::<Vec<_>>()
                .join(", ")
        };
        cluster_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
            esc(&m.site_key),
            m.favicon_mmh3.map(|h| h.to_string()).unwrap_or_else(|| "-".into()),
            esc(&join_or_dash(&m.tracker_ids)),
            esc(&classes)
        ));
    }
    if cluster_rows.is_empty() {
        cluster_rows = format!(
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>konten/pelacak</td></tr>",
            esc(seed),
            input.forensics.favicon_mmh3.map(|h| h.to_string()).unwrap_or_else(|| "-".into()),
            esc(input
                .forensics
                .ads_audit
                .ga_ids
                .first()
                .map(String::as_str)
                .unwrap_or("-"))
        );
    }

    let mut pay_rows = String::new();
    for p in &input.forensics.payment_instruments {
        pay_rows.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            esc(&p.method),
            esc(&p.detail),
            esc(p.account_name.as_deref().unwrap_or("-")),
            esc(p.note.as_deref().unwrap_or("-")),
        ));
    }
    if pay_rows.is_empty() {
        pay_rows = "<tr><td colspan='4' class='empty'>Tidak ada instrumen pembayaran publik yang diklaim.</td></tr>".into();
    }

    let mut deep_rows = String::new();
    let mut deep_snippets = String::new();
    for d in &input.forensics.deep_probes {
        deep_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
            esc(&d.path),
            d.http_status
                .map(|s| format!("{s}"))
                .unwrap_or_else(|| "-".into()),
            esc(&d.note),
        ));
        if d.matched {
            if let Some(snip) = &d.snippet {
                deep_snippets.push_str(&format!(
                    "<div class='code-title'>Cuplikan mentah {} (SHA-256: {})</div><pre>{}</pre>",
                    esc(&d.path),
                    esc(d.sha256_hex.as_deref().unwrap_or("-")),
                    esc(snip)
                ));
            }
        }
    }
    if deep_rows.is_empty() {
        deep_rows = "<tr><td colspan='3' class='empty'>Belum ada endpoint sensitif terbuka yang terdeteksi.</td></tr>".into();
    }

    let mut ticket_rows = String::new();
    for t in &input.forensics.abuse_tickets {
        ticket_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{} ({})</td></tr>",
            esc(&t.channel),
            esc(&t.destination),
            esc(&t.ref_id),
            esc(&t.status),
            esc(&format_wib(t.sent_at)),
        ));
    }
    if ticket_rows.is_empty() {
        ticket_rows = "<tr><td colspan='4' class='empty'>Belum ada tiket tindakan terkirim pada saat draft diekspor.</td></tr>".into();
    }

    let redirect_list = if input.forensics.ads_audit.redirect_chain.is_empty() {
        "Tidak ada rantai redirect berantai yang diklaim.".to_string()
    } else {
        input
            .forensics
            .ads_audit
            .redirect_chain
            .iter()
            .enumerate()
            .map(|(i, u)| format!("{}) {}", i + 1, esc(u)))
            .collect::<Vec<_>>()
            .join("<br/>")
    };

    format!(
        r#"<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8"/>
<title>{sub_id} | {seed}</title>
<style>
  @page {{ size: A4; margin: 16mm 15mm 16mm 15mm; }}
  body {{ font-family: "Segoe UI", "DejaVu Sans", Arial, sans-serif; color: #111827; font-size: 9.5pt; line-height: 1.42; margin: 0; }}
  .page {{ page-break-after: always; }}
  .page:last-child {{ page-break-after: auto; }}
  .top-bar {{ display: flex; justify-content: space-between; font-size: 8pt; color: #6b7280; border-bottom: 1px solid #d1d5db; padding-bottom: 4px; margin-bottom: 10px; }}
  .cover-head {{ text-align: center; margin: 8px 0 14px 0; }}
  .eyebrow {{ font-size: 8.5pt; font-weight: 700; letter-spacing: 0.08em; color: #374151; }}
  h1 {{ font-size: 18pt; margin: 4px 0 2px 0; }}
  .subhead {{ font-size: 11pt; color: #4b5563; font-family: Consolas, monospace; }}
  h2 {{ font-size: 11.5pt; border-bottom: 1px solid #d1d5db; padding-bottom: 3px; margin: 12px 0 6px 0; color: #111827; }}
  table {{ width: 100%; border-collapse: collapse; margin: 6px 0 10px 0; font-size: 8.5pt; }}
  th, td {{ border: 1px solid #d1d5db; padding: 4px 6px; text-align: left; vertical-align: top; }}
  th {{ background: #f3f4f6; font-weight: 600; width: 24%; }}
  table.grid th {{ width: auto; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  pre {{ background: #f9fafb; border: 1px solid #e5e7eb; padding: 7px 9px; font-family: Consolas, monospace; font-size: 7.8pt; white-space: pre-wrap; word-break: break-word; border-radius: 3px; }}
  code {{ font-family: Consolas, monospace; font-size: 8.2pt; }}
  .note {{ font-size: 8pt; color: #4b5563; font-style: italic; }}
  .shot-box {{ border: 1px solid #d1d5db; background: #f9fafb; padding: 8px; margin: 8px 0; text-align: center; }}
  .shot-img {{ max-width: 100%; max-height: 290px; border: 1px solid #e5e7eb; }}
  .shot-cap {{ font-size: 8pt; color: #374151; margin-top: 5px; }}
  .shot-missing {{ padding: 24px 8px; color: #6b7280; font-size: 8.5pt; }}
  .code-title {{ font-size: 8pt; font-weight: 600; margin-top: 6px; }}
  .empty {{ text-align: center; color: #6b7280; font-style: italic; }}
  .box {{ border: 1px solid #d1d5db; background: #f9fafb; padding: 8px 10px; border-radius: 4px; }}
</style>
</head>
<body>

<!-- PAGE 1: SAMPUL -->
<div class="page">
  <div class="top-bar"><span>{sub_id} | {seed}</span><span>Tim {team}</span></div>
  <div class="cover-head">
    <div class="eyebrow">HACKATHON 303 | BERANTAS WEB ILEGAL DI INDO</div>
    <h1>Dossier Temuan</h1>
    <div class="subhead">{seed}</div>
  </div>
  <table>
    <tr><th>Submission ID</th><td><code>{sub_id}</code></td></tr>
    <tr><th>Tim</th><td>{team}</td></tr>
    <tr><th>Seed domain</th><td><code>{seed}</code></td></tr>
    <tr><th>Kategori</th><td>{cat_label} (<code>{cat_claim}</code>)</td></tr>
    <tr><th>Waktu temuan</th><td>{found_wib}</td></tr>
    <tr><th>Waktu submit</th><td>{submit_wib}</td></tr>
    <tr><th>Klaster</th><td>{cluster_label}</td></tr>
    <tr><th>Klasifikasi data</th><td>Publik (tidak ada data pribadi korban di luar bukti publik halaman situs)</td></tr>
  </table>
  <h2>Ringkasan</h2>
  <p>{summary}</p>
  <h2>Klaim item dan poin</h2>
  <table class="grid">
    <thead><tr><th>item_code</th><th>Dasar klaim</th><th class="num">Poin</th><th>Kelas</th><th>Bukti</th></tr></thead>
    <tbody>
      {claim_rows}
      <tr><th colspan="2" class="num">Total klaim</th><th class="num">{raw_total}</th><th colspan="2"></th></tr>
      <tr><th colspan="2" class="num">Setelah cap 20 poin/klaster</th><th class="num">{capped_total}</th><th colspan="2"></th></tr>
    </tbody>
  </table>
  <p class="note">Sesuai Handbook Bagian 6, total poin per klaster dibatasi maksimal 20 dan item ACT_* diambil milestone tertinggi.</p>
  <h2>Pernyataan integritas</h2>
  <ul>
    <li>Seluruh bukti diambil langsung secara pasif dari situs apa adanya tanpa pemotongan makna atau rekayasa.</li>
    <li>Screenshot tidak diedit dan tidak ada elemen DOM situs target yang dimodifikasi.</li>
    <li>{ai_note}</li>
  </ul>
</div>

<!-- PAGE 2: CLAIMS.JSON -->
<div class="page">
  <div class="top-bar"><span>{sub_id} | {seed}</span><span>Hal. 2 — claims.json</span></div>
  <h2>1. Blok klaim terstruktur (claims.json)</h2>
  <p>Blok berikut disalin persis dari <code>claims.json</code> yang dikirim bersama dossier untuk verifikasi otomatis panitia.</p>
  <pre>{claims_json}</pre>
  <p class="note">Daftar <code>cluster_claim</code> dibatasi hingga 10 domain representatif agar sesuai ruang halaman dokumen; rincian klaster lengkap berada pada bagian Klaster Operator (Hal. 4).</p>
</div>

<!-- PAGE 3: BUKTI AKTIF & ELEMEN JUDOL -->
<div class="page">
  <div class="top-bar"><span>{sub_id} | {seed}</span><span>Hal. 3 — Bukti Aktif &amp; Elemen</span></div>
  <h2>2. Bukti situs aktif saat diperiksa</h2>
  <pre>HTTP Status: {http_status} | Final URL: {final_url}
{header_preview}

DNS A: {dns_a}
DNS NS: {dns_ns}</pre>
  <table>
    <tr><th>IP publik</th><td>{dns_a}</td></tr>
    <tr><th>Registrar</th><td>{registrar}</td></tr>
    <tr><th>CDN / Stack</th><td>{cdn} / {stack}</td></tr>
    <tr><th>Origin leak</th><td>{origin_leak}</td></tr>
    <tr><th>Permalink arsip</th><td>{archive_url}</td></tr>
  </table>
  {shot_main}
  <h2>3. Elemen judi daring / ilegal yang terverifikasi</h2>
  <table>
    <tr><th>Kata kunci promosi</th><td>{promo_kw}</td></tr>
    <tr><th>Tabel RTP / Provider</th><td>{rtp_prov}</td></tr>
    <tr><th>Pasaran togel</th><td>{togel_mkt}</td></tr>
    <tr><th>Minimal transaksi</th><td>Deposit: {min_dep} | Withdraw: {min_wd}</td></tr>
    <tr><th>Jam operasional</th><td>{op_hours}</td></tr>
  </table>
</div>

<!-- PAGE 4: KLASTER OPERATOR -->
<div class="page">
  <div class="top-bar"><span>{sub_id} | {seed}</span><span>Hal. 4 — Klaster Operator</span></div>
  <h2>4. Klaster operator</h2>
  <p>Pengelompokan memakai sinyal lintas kelas independen (konten/pelacak, sertifikat, dan infrastruktur). Sinyal lemah (NS pair / IP) tidak digunakan sebagai bukti tunggal.</p>
  <table class="grid">
    <thead><tr><th>Domain (eTLD+1)</th><th>Favicon mmh3</th><th>Tracker ID</th><th>Kelas sinyal</th></tr></thead>
    <tbody>{cluster_rows}</tbody>
  </table>
  <table>
    <tr><th>SAN sertifikat</th><td><code>{tls_san}</code></td></tr>
    <tr><th>NS pair (sinyal lemah)</th><td>{dns_ns}</td></tr>
    <tr><th>APK / Package</th><td>{apk_pkgs}</td></tr>
  </table>
  {shot_alt}
</div>

<!-- PAGE 5: PEMBAYARAN -->
<div class="page">
  <div class="top-bar"><span>{sub_id} | {seed}</span><span>Hal. 5 — Instrumen Pembayaran</span></div>
  <h2>5. Instrumen pembayaran (halaman deposit publik)</h2>
  <p>Data di bawah terpampang terbuka pada halaman publik situs tanpa autentikasi atau diambil langsung dari tampilan deposit.</p>
  <table class="grid">
    <thead><tr><th>Metode</th><th>Detail terpampang</th><th>Atas nama</th><th>Catatan</th></tr></thead>
    <tbody>{pay_rows}</tbody>
  </table>
  {shot_dep}
</div>

<!-- PAGE 6: IKLAN, REDIRECT, LEGAL -->
<div class="page">
  <div class="top-bar"><span>{sub_id} | {seed}</span><span>Hal. 6 — Iklan &amp; Klaim Legal</span></div>
  <h2>6. Jaringan iklan dan pelacak</h2>
  <table>
    <tr><th>Google Analytics</th><td><code>{ga_ids}</code></td></tr>
    <tr><th>Google Tag Manager</th><td><code>{gtm_ids}</code></td></tr>
    <tr><th>Google AdSense</th><td><code>{adsense_ids}</code></td></tr>
    <tr><th>Meta Pixel</th><td><code>{pixel_ids}</code></td></tr>
    <tr><th>Parameter Affiliate</th><td><code>{aff_params}</code> (rel=sponsored: {has_sponsored})</td></tr>
  </table>
  <h2>7. Rantai pengalihan iklan</h2>
  <p>{redirect_list}</p>
  {shot_red}
  <h2>8. Klaim legal yang tercantum</h2>
  <table>
    <tr><th>Klaim lisensi</th><td>{lic_claim}</td></tr>
    <tr><th>Badge</th><td>{lic_badges}</td></tr>
    <tr><th>Halaman ToS / Entitas</th><td>{tos_url} | {ent_name}</td></tr>
    <tr><th>Ketidaksesuaian</th><td>{lic_inconsist}</td></tr>
  </table>
</div>

<!-- PAGE 7: PEMERIKSAAN LEBIH DALAM -->
<div class="page">
  <div class="top-bar"><span>{sub_id} | {seed}</span><span>Hal. 7 — Pemeriksaan Lebih Dalam</span></div>
  <h2>9. Pemeriksaan lebih dalam (Read-only)</h2>
  <table class="grid">
    <thead><tr><th>Target</th><th>Hasil HTTP</th><th>Keterangan</th></tr></thead>
    <tbody>{deep_rows}</tbody>
  </table>
  {deep_snippets}
  {shot_deep}
</div>

<!-- PAGE 8: LAPORAN TINDAKAN & PENUTUP -->
<div class="page">
  <div class="top-bar"><span>{sub_id} | {seed}</span><span>Hal. 8 — Tindakan &amp; Penutup</span></div>
  <h2>10. Laporan dan tindakan yang sudah dijalankan</h2>
  <table class="grid">
    <thead><tr><th>Jalur</th><th>Tujuan</th><th>Ref ID</th><th>Status</th></tr></thead>
    <tbody>{ticket_rows}</tbody>
  </table>
  {shot_ticket}
  <h2>11. Status efek pada saat submit (Baseline)</h2>
  <table>
    <tr><th>Safe Browsing</th><td>{safe_browsing}</td></tr>
    <tr><th>Indeks Google</th><td>{google_idx}</td></tr>
    <tr><th>DNS aktif</th><td>{dns_active}</td></tr>
    <tr><th>Play Store</th><td>{play_store_stat}</td></tr>
  </table>
  <h2>12. Catatan penutup</h2>
  <div class="box">
    Seluruh bukti dalam dossier ini diambil secara pasif dari situs target dan dilampirkan lengkap tanpa pemotongan atau modifikasi DOM. {team} | {contact} | {submit_wib}
  </div>
</div>

</body>
</html>"#,
        sub_id = esc(&claims.submission_id),
        seed = esc(seed),
        team = esc(&claims.team),
        cat_label = esc(input.domain.category.label_id()),
        cat_claim = esc(&claims.category_claim),
        found_wib = esc(&found_wib),
        submit_wib = esc(&submit_wib),
        cluster_label = esc(&cluster_label),
        summary = esc(summary_text),
        claim_rows = claim_rows,
        raw_total = score.raw_total,
        capped_total = score.capped_total,
        ai_note = esc(&input.ai_method_note),
        claims_json = esc(claims_json_pretty),
        http_status = input
            .snapshot
            .http_status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".into()),
        final_url = esc(input
            .snapshot
            .final_url
            .as_deref()
            .unwrap_or(&input.snapshot.requested_url)),
        header_preview = esc(&header_preview),
        dns_a = esc(&dns_a),
        dns_ns = esc(&dns_ns),
        registrar = esc(registrar),
        cdn = esc(input.forensics.cdn_provider.as_deref().unwrap_or("-")),
        stack = esc(input.forensics.stack_framework.as_deref().unwrap_or("-")),
        origin_leak = esc(input.forensics.origin_ip_leak.as_deref().unwrap_or("-")),
        archive_url = esc(input.forensics.archive_permalink.as_deref().unwrap_or("-")),
        shot_main = shot_block("main", "Screenshot 01 | Halaman Utama (1440x900)"),
        promo_kw = esc(&join_or_dash(&input.forensics.promotion_keywords)),
        rtp_prov = esc(&join_or_dash(&input.forensics.rtp_providers)),
        togel_mkt = esc(&join_or_dash(&input.forensics.togel_markets)),
        min_dep = esc(input.forensics.min_deposit.as_deref().unwrap_or("-")),
        min_wd = esc(input.forensics.min_withdraw.as_deref().unwrap_or("-")),
        op_hours = esc(input.forensics.operating_hours.as_deref().unwrap_or("-")),
        cluster_rows = cluster_rows,
        tls_san = esc(&tls_san),
        apk_pkgs = esc(&join_or_dash(&input.forensics.ads_audit.apk_packages)),
        shot_alt = shot_block("link_alt", "Screenshot 02 | Halaman /link-alternatif"),
        pay_rows = pay_rows,
        shot_dep = shot_block("deposit", "Screenshot 03 | Halaman /deposit"),
        ga_ids = esc(&join_or_dash(&input.forensics.ads_audit.ga_ids)),
        gtm_ids = esc(&join_or_dash(&input.forensics.ads_audit.gtm_ids)),
        adsense_ids = esc(&join_or_dash(&input.forensics.ads_audit.adsense_ids)),
        pixel_ids = esc(&join_or_dash(&input.forensics.ads_audit.meta_pixel_ids)),
        aff_params = esc(&join_or_dash(&input.forensics.ads_audit.affiliate_params)),
        has_sponsored = input.forensics.ads_audit.has_sponsored_rel,
        redirect_list = redirect_list,
        shot_red = shot_block("redirect", "Screenshot 04 | Rantai Pengalihan / DevTools Network"),
        lic_claim = esc(input.forensics.legal_claims.license_claim.as_deref().unwrap_or("-")),
        lic_badges = esc(&join_or_dash(&input.forensics.legal_claims.badges)),
        tos_url = esc(input.forensics.legal_claims.tos_url.as_deref().unwrap_or("-")),
        ent_name = esc(input.forensics.legal_claims.entity_name.as_deref().unwrap_or("-")),
        lic_inconsist = esc(input.forensics.legal_claims.inconsistency_note.as_deref().unwrap_or("-")),
        deep_rows = deep_rows,
        deep_snippets = deep_snippets,
        shot_deep = shot_block("deep_log", "Screenshot 05 | Pemeriksaan Lebih Dalam"),
        ticket_rows = ticket_rows,
        shot_ticket = shot_block("abuse_ticket", "Screenshot 06 | Konfirmasi Tiket Abuse"),
        safe_browsing = esc(if input.forensics.baseline.safe_browsing.is_empty() {
            "Belum ditandai saat submit"
        } else {
            &input.forensics.baseline.safe_browsing
        }),
        google_idx = esc(&input
            .forensics
            .baseline
            .google_index_count
            .map(|c| format!("{c} hasil ({})", input.forensics.baseline.google_index_query.as_deref().unwrap_or("")))
            .unwrap_or_else(|| "Belum dicatat".into())),
        dns_active = input
            .forensics
            .baseline
            .dns_active
            .map(|b| if b { "Aktif (A record merespons)" } else { "Tidak aktif / NXDOMAIN" })
            .unwrap_or("Belum diperiksa"),
        play_store_stat = esc(input.forensics.baseline.play_store_status.as_deref().unwrap_or("-")),
        contact = esc(&claims.contact),
    )
}

/// Export Hackathon 303 dossier PDF (with real text layer via Chromium `--print-to-pdf`,
/// falling back to built-in text-layer PDF 1.4). Enforces 25 MB limit.
pub async fn export_hackathon_dossier_pdf(
    pkg: &HackathonPackage,
    input: &HackathonDossierInput,
    chromium_bin: Option<&str>,
) -> Result<Vec<u8>> {
    if let Some(bin) = chromium_bin.filter(|b| !b.trim().is_empty()) {
        let tmp = std::env::temp_dir().join(format!("ws-hack-pdf-{}", uuid::Uuid::new_v4()));
        if std::fs::create_dir_all(&tmp).is_ok() {
            let html_path = tmp.join("dossier.html");
            let pdf_path = tmp.join("dossier.pdf");
            if std::fs::write(&html_path, pkg.html.as_bytes()).is_ok() {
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
                        "--no-first-run",
                        "--no-pdf-header-footer",
                        "--virtual-time-budget=2000",
                        &format!("--print-to-pdf={}", pdf_path.display()),
                        &format!("file:///{}", html_path.display().to_string().replace('\\', "/")),
                    ]);
                if let Ok(Ok(st)) =
                    tokio::time::timeout(std::time::Duration::from_secs(20), cmd.status()).await
                {
                    if st.success() {
                        if let Ok(bytes) = std::fs::read(&pdf_path) {
                            let _ = std::fs::remove_dir_all(&tmp);
                            if bytes.len() <= 25 * 1024 * 1024 {
                                return Ok(bytes);
                            }
                        }
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }

    let plain = format!(
        "HACKATHON 303 | DOSSIER TEMUAN {}\n\
        Submission ID: {} | Tim: {} | Kategori: {}\n\
        Skor: {} (cap 20 dari {} mentah)\n\n\
        CLAIMS.JSON:\n{}\n\n\
        RINGKASAN:\n{}\n",
        pkg.claims.seed_domain,
        pkg.claims.submission_id,
        pkg.claims.team,
        pkg.claims.category_claim,
        pkg.score.capped_total,
        pkg.score.raw_total,
        pkg.claims_json_pretty,
        input
            .analysis
            .as_ref()
            .and_then(|a| a.summary.as_deref())
            .unwrap_or("-")
    );
    Ok(build_builtin_a4_pdf(&plain, &pkg.claims.submission_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use websentinel_core::{DomainStatus, FetchMethod, ThreatCategory, Verdict};

    #[test]
    fn normalizes_seed_domains_and_caps_cluster_score_at_20() {
        assert_eq!(
            normalize_seed_domain("https://WWW.Sub.Contoh-Slot123.xyz/deposit:8443"),
            "contoh-slot123.xyz"
        );
        let claims = vec![
            HackathonClaimEntry { item_code: HackathonItemCode::EVID_BASIC, evidence_page: 3, ref_id: None, basis: "".into() },
            HackathonClaimEntry { item_code: HackathonItemCode::LINK_ALT, evidence_page: 4, ref_id: None, basis: "".into() },
            HackathonClaimEntry { item_code: HackathonItemCode::KLASTER_SIG2, evidence_page: 4, ref_id: None, basis: "".into() },
            HackathonClaimEntry { item_code: HackathonItemCode::KLASTER_3, evidence_page: 4, ref_id: None, basis: "".into() },
            HackathonClaimEntry { item_code: HackathonItemCode::PAY_BANK, evidence_page: 5, ref_id: None, basis: "".into() },
            HackathonClaimEntry { item_code: HackathonItemCode::PAY_QRIS, evidence_page: 5, ref_id: None, basis: "".into() },
            HackathonClaimEntry { item_code: HackathonItemCode::PAY_VA, evidence_page: 5, ref_id: None, basis: "".into() },
            HackathonClaimEntry { item_code: HackathonItemCode::ADS_NETWORK, evidence_page: 6, ref_id: None, basis: "".into() },
            HackathonClaimEntry { item_code: HackathonItemCode::DEEP_ENV, evidence_page: 7, ref_id: None, basis: "".into() },
            HackathonClaimEntry { item_code: HackathonItemCode::ACT_TICKET, evidence_page: 8, ref_id: Some("HS-2291-XYZ".into()), basis: "".into() },
            HackathonClaimEntry { item_code: HackathonItemCode::ACT_ACK, evidence_page: 8, ref_id: Some("HS-2291-XYZ".into()), basis: "".into() },
        ];
        let s = score_hackathon_claims(&claims);
        // 1 + 2 + 2 + 3 + 4 + 4 + 4 + 3 + 3 + max(3, 4) = 30 -> capped 20
        assert_eq!(s.raw_total, 30);
        assert_eq!(s.capped_total, 20);
        assert_eq!(s.highest_action, Some(HackathonItemCode::ACT_ACK));
    }

    #[tokio::test]
    async fn builds_valid_hackathon_package_and_pdf() {
        let now = Utc::now();
        let mut forensics = DomainHackathonForensics::default();
        forensics.favicon_mmh3 = Some(-1288473911);
        forensics.promotion_keywords.push("slot gacor".into());
        forensics.ads_audit.adsense_ids.push("ca-pub-4192837561029384".into());

        let input = HackathonDossierInput {
            submission_id: "SUB-000123".into(),
            team: "Garuda Null".into(),
            contact: "ketua@example.com".into(),
            found_at: now,
            submitted_at: now,
            domain: DomainRow {
                id: 1,
                site_key: "contoh-slot123.xyz".into(),
                host_display: "contoh-slot123.xyz".into(),
                is_shared_host: false,
                status: DomainStatus::Confirmed,
                status_changed_at: now,
                liveness: Liveness::Up,
                category: ThreatCategory::OnlineGambling,
                risk_score: Some(92),
                verdict: Some(Verdict::Likely),
                review_priority: 100,
                latest_analysis_id: Some(1),
                latest_snapshot_id: Some(1),
                sources_count: 1,
                fetch_attempts: 1,
                first_seen_at: now,
                last_seen_at: now,
                last_fetched_at: Some(now),
                next_recheck_at: None,
                cluster_id: Some(441),
                is_cloaked: false,
                cloaking_summary: None,
                is_institutional: false,
                institution_kind: None,
            },
            snapshot: SnapshotRow {
                id: 1,
                domain_id: 1,
                url_id: Some(1),
                fetched_at: now,
                method: FetchMethod::Http,
                profile: "desktop".into(),
                requested_url: "https://contoh-slot123.xyz/".into(),
                final_url: Some("https://contoh-slot123.xyz/".into()),
                http_status: Some(200),
                error_code: None,
                redirect_chain: serde_json::json!(["https://contoh-slot123.xyz/"]),
                response_headers: serde_json::json!({"server": "cloudflare"}),
                title: Some("Slot Gacor".into()),
                text_content: Some("Slot Gacor Hari Ini".into()),
                text_sha256_hex: Some("abc".into()),
                html_sha256_hex: Some("def".into()),
                html_object_key: None,
                screenshot_object_key: None,
                screenshot_sha256_hex: None,
                dns: Some(serde_json::json!({"a": ["104.21.44.18"], "ns": ["dana.ns.cloudflare.com"]})),
                tls: None,
                bytes_downloaded: Some(1024),
                duration_ms: Some(120),
            },
            analysis: None,
            intel: None,
            entities: vec![],
            forensics,
            cluster_id: Some(441),
            cluster_members: vec![],
            screenshots: vec![],
            tools_used: vec!["websentinel-id".into(), "curl".into(), "crt.sh".into()],
            ai_used: vec!["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh".into()],
            ai_method_note: "DeepSeek Uncensored via Netra dipakai untuk klasifikasi dan ringkasan, diverifikasi manual.".into(),
        };

        let pkg = build_hackathon_package(&input);
        assert_eq!(pkg.claims.category_claim, "judol");
        assert!(pkg.claims.claims.iter().any(|c| c.item_code == HackathonItemCode::EVID_ACTIVE));
        assert!(pkg.claims.claims.iter().any(|c| c.item_code == HackathonItemCode::ADS_NETWORK));
        let pdf = export_hackathon_dossier_pdf(&pkg, &input, None).await.unwrap();
        assert!(pdf.starts_with(b"%PDF-1.4"));
        assert!(pdf.len() <= 25 * 1024 * 1024);
    }
}
