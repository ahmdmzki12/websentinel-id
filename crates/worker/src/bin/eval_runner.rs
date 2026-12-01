use anyhow::Result;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use websentinel_core::fusion::FusionConfig;
use websentinel_core::{AppConfig, ThreatCategory, Verdict, fuse};
use websentinel_extractors::{
    BanksConfig, BrandsConfig, HeuristicContext, LexiconEngine, extract_entities, parse_html,
    score_heuristics,
};

#[derive(Debug, Deserialize)]
struct EvalSample {
    #[allow(dead_code)]
    id: String,
    site_key: String,
    url: String,
    label: ThreatCategory,
    split: String,
    domain_age_days: Option<i64>,
    html: String,
}

fn main() -> Result<()> {
    let cfg = AppConfig::from_env();
    let dataset_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("eval/dataset.jsonl"));
    let split_filter = std::env::args().nth(2).unwrap_or_else(|| "test".into());

    let lexicon = LexiconEngine::from_yaml_file(&cfg.config_dir.join("lexicon.id.yaml"))?;
    let banks = BanksConfig::from_yaml_file(&cfg.config_dir.join("banks.yaml"))
        .unwrap_or_else(|_| BanksConfig::builtin_default());
    let brands = BrandsConfig::from_yaml_file(&cfg.config_dir.join("brands.yaml"))
        .unwrap_or_else(|_| BrandsConfig::builtin_default());

    let raw = std::fs::read_to_string(&dataset_path)?;
    let samples: Vec<EvalSample> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;

    let selected: Vec<&EvalSample> = samples
        .iter()
        .filter(|s| split_filter == "all" || s.split == split_filter)
        .collect();

    let fusion_cfg = FusionConfig::from(&cfg);
    let mut total = 0usize;
    let mut llm_avoided = 0usize;
    let mut likely_tp = 0usize;
    let mut likely_fp = 0usize;
    let mut gamble_total = 0usize;
    let mut gamble_recalled = 0usize;
    let mut hard_neg_total = 0usize;
    let mut hard_neg_fp = 0usize;
    let mut confusion: BTreeMap<(String, String), usize> = BTreeMap::new();

    for s in &selected {
        total += 1;
        let parsed = parse_html(&s.html, Some(&s.url), &s.site_key);
        let (entities, mentions_qris) = extract_entities(&parsed.text_content, &s.html, &banks);
        let heur = score_heuristics(
            &HeuristicContext {
                site_key: &s.site_key,
                host_ascii: &s.site_key,
                idn_mixed_script: false,
                domain_age_days: s.domain_age_days,
                parsed: &parsed,
                entities: &entities,
                mentions_qris,
                allowlisted: false,
            },
            &lexicon,
            &brands,
        );

        if heur.score < cfg.t_llm {
            llm_avoided += 1;
        }

        let decision = fuse(heur.score, heur.category, None, &entities, false, fusion_cfg);
        let is_positive_truth = s.label != ThreatCategory::Benign;
        let predicted_illegal = matches!(decision.verdict, Verdict::Likely | Verdict::Suspected);

        if decision.verdict == Verdict::Likely {
            if is_positive_truth {
                likely_tp += 1;
            } else {
                likely_fp += 1;
            }
        }

        if s.label == ThreatCategory::OnlineGambling {
            gamble_total += 1;
            if predicted_illegal && decision.final_category == ThreatCategory::OnlineGambling {
                gamble_recalled += 1;
            }
        }

        if s.label == ThreatCategory::Benign {
            hard_neg_total += 1;
            if predicted_illegal {
                hard_neg_fp += 1;
            }
        }

        let key = (
            s.label.as_str().to_string(),
            if predicted_illegal {
                decision.final_category.as_str().to_string()
            } else {
                "benign".to_string()
            },
        );
        *confusion.entry(key).or_insert(0) += 1;
    }

    let likely_prec = if likely_tp + likely_fp > 0 {
        likely_tp as f64 / (likely_tp + likely_fp) as f64 * 100.0
    } else {
        100.0
    };
    let gamble_rec = if gamble_total > 0 {
        gamble_recalled as f64 / gamble_total as f64 * 100.0
    } else {
        0.0
    };
    let hn_fp_rate = if hard_neg_total > 0 {
        hard_neg_fp as f64 / hard_neg_total as f64 * 100.0
    } else {
        0.0
    };
    let llm_avoided_pct = if total > 0 {
        llm_avoided as f64 / total as f64 * 100.0
    } else {
        0.0
    };
    let llm_called_per_1k = (1000.0 * (1.0 - llm_avoided_pct / 100.0)).round();
    // Estimate: ~1,200 input tokens + 250 output tokens per LLM call
    let est_cost_per_1k = llm_called_per_1k
        * ((1200.0 / 1_000_000.0) * cfg.llm_input_cost_per_1m
            + (250.0 / 1_000_000.0) * cfg.llm_output_cost_per_1m);

    println!("=== WebSentinel ID Evaluation Report (split: {split_filter}) ===");
    println!("Total samples           : {total}");
    println!("Verdict `likely` prec.  : {likely_prec:.1}% ({likely_tp} TP / {likely_fp} FP)");
    println!("Recall online_gambling  : {gamble_rec:.1}% ({gamble_recalled}/{gamble_total})");
    println!("Hard-negative FP rate   : {hn_fp_rate:.1}% ({hard_neg_fp}/{hard_neg_total})");
    println!("LLM avoided by H<T_llm  : {llm_avoided_pct:.1}% ({llm_avoided}/{total})");
    println!("Est. LLM cost / 1k dom. : ${est_cost_per_1k:.4}");
    println!("\nConfusion (truth -> predicted):");
    for ((truth, pred), cnt) in &confusion {
        println!("  {truth:20} -> {pred:20} : {cnt}");
    }

    Ok(())
}
