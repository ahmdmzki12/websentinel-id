use crate::config::AppConfig;
use crate::types::{DomainStatus, ExtractedEntity, LlmAnalysisOutput, ThreatCategory, Verdict};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FusionDecision {
    pub final_score: u8,
    pub final_category: ThreatCategory,
    pub verdict: Verdict,
    pub target_status: DomainStatus,
    pub payment_boost_applied: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct FusionConfig {
    pub w_llm: f64,
    pub w_heur: f64,
    pub t_low: u8,
    pub t_review: u8,
    pub t_likely: u8,
}

impl From<&AppConfig> for FusionConfig {
    fn from(cfg: &AppConfig) -> Self {
        Self {
            w_llm: cfg.w_llm,
            w_heur: cfg.w_heur,
            t_low: cfg.t_low,
            t_review: cfg.t_review,
            t_likely: cfg.t_likely,
        }
    }
}

impl Default for FusionConfig {
    fn default() -> Self {
        Self {
            w_llm: 0.7,
            w_heur: 0.3,
            t_low: 30,
            t_review: 60,
            t_likely: 85,
        }
    }
}

/// Pure score fusion and verdict routing function per §F4 and §7.5.
pub fn fuse(
    heuristic_score: u8,
    heuristic_category: ThreatCategory,
    llm: Option<&LlmAnalysisOutput>,
    entities: &[ExtractedEntity],
    allowlisted: bool,
    cfg: FusionConfig,
) -> FusionDecision {
    if allowlisted {
        return FusionDecision {
            final_score: 0,
            final_category: ThreatCategory::Benign,
            verdict: Verdict::Benign,
            target_status: DomainStatus::Dismissed,
            payment_boost_applied: false,
        };
    }

    let h = heuristic_score.min(100);
    let (base_score, mut final_category) = match llm {
        Some(out) => {
            let l = out.risk_score.min(100) as f64;
            let raw = (cfg.w_llm * l + cfg.w_heur * (h as f64)).round();
            let clamped = raw.clamp(0.0, 100.0) as u8;
            let cat = if out.category != ThreatCategory::Unknown {
                out.category
            } else {
                heuristic_category
            };
            (clamped, cat)
        }
        None => (h, heuristic_category),
    };

    let has_validated_payment = entities.iter().any(|e| e.kind.is_payment());
    let payment_boost_applied =
        has_validated_payment && final_category == ThreatCategory::OnlineGambling;
    let final_score = if payment_boost_applied {
        base_score.saturating_add(10).min(100)
    } else {
        base_score
    };

    let verdict = if final_score >= cfg.t_likely {
        Verdict::Likely
    } else if final_score >= cfg.t_review {
        Verdict::Suspected
    } else if final_score >= cfg.t_low {
        Verdict::Low
    } else {
        Verdict::Benign
    };

    if verdict == Verdict::Benign && final_category == ThreatCategory::Unknown {
        final_category = ThreatCategory::Benign;
    }

    let target_status = match verdict {
        Verdict::Likely | Verdict::Suspected => DomainStatus::PendingReview,
        Verdict::Low => DomainStatus::LowRisk,
        Verdict::Benign => DomainStatus::Dismissed,
    };

    FusionDecision {
        final_score,
        final_category,
        verdict,
        target_status,
        payment_boost_applied,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::EntityKind;

    fn sample_llm(risk: u8, cat: ThreatCategory) -> LlmAnalysisOutput {
        LlmAnalysisOutput {
            category: cat,
            risk_score: risk,
            confidence: 0.9,
            summary_id: "Situs ini terindikasi judi daring.".into(),
            signals: vec![],
            payment_mentions: vec![],
            brand_impersonated: None,
            language: "id".into(),
            needs_human_attention: false,
        }
    }

    #[test]
    fn allowlist_always_overrides_to_benign() {
        let llm = sample_llm(98, ThreatCategory::OnlineGambling);
        let d = fuse(
            95,
            ThreatCategory::OnlineGambling,
            Some(&llm),
            &[],
            true,
            FusionConfig::default(),
        );
        assert_eq!(d.final_score, 0);
        assert_eq!(d.verdict, Verdict::Benign);
        assert_eq!(d.target_status, DomainStatus::Dismissed);
    }

    #[test]
    fn weighted_fusion_and_payment_boost_work() {
        let llm = sample_llm(80, ThreatCategory::OnlineGambling);
        let entities = vec![ExtractedEntity {
            kind: EntityKind::BankAccount,
            provider: "BCA".into(),
            value: "1234567890".into(),
            strength: 2,
            context_excerpt: None,
        }];
        // 0.7 * 80 + 0.3 * 70 = 56 + 21 = 77; +10 boost = 87 -> Likely
        let d = fuse(
            70,
            ThreatCategory::OnlineGambling,
            Some(&llm),
            &entities,
            false,
            FusionConfig::default(),
        );
        assert_eq!(d.final_score, 87);
        assert!(d.payment_boost_applied);
        assert_eq!(d.verdict, Verdict::Likely);
        assert_eq!(d.target_status, DomainStatus::PendingReview);
    }

    #[test]
    fn heuristic_only_routes_correctly() {
        let d = fuse(
            45,
            ThreatCategory::OnlineGambling,
            None,
            &[],
            false,
            FusionConfig::default(),
        );
        assert_eq!(d.final_score, 45);
        assert_eq!(d.verdict, Verdict::Low);
        assert_eq!(d.target_status, DomainStatus::LowRisk);
    }
}
