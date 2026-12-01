use crate::normalize_text::normalize_for_lexicon;
use aho_corasick::AhoCorasick;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use websentinel_core::{LexiconMatch, ThreatCategory};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LexiconTerm {
    pub term: String,
    pub match_kind: LexiconMatch,
    pub tier: i16,
    pub category: ThreatCategory,
    pub applies_to: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct LexiconMatchHit {
    pub term: String,
    pub tier: i16,
    pub category: ThreatCategory,
}

#[derive(Debug, Clone)]
pub struct LexiconEngine {
    pub version: String,
    content_terms: Vec<LexiconTerm>,
    content_ac: Option<AhoCorasick>,
    content_ac_indices: Vec<usize>,
    content_regexes: Vec<(Regex, usize)>,
    host_token_terms: HashSet<String>,
    host_regexes: Vec<Regex>,
}

impl LexiconEngine {
    pub fn build(version: String, terms: Vec<LexiconTerm>) -> Self {
        let mut content_terms = Vec::new();
        let mut ac_patterns = Vec::new();
        let mut content_ac_indices = Vec::new();
        let mut content_regexes = Vec::new();
        let mut host_token_terms = HashSet::new();

        for term in terms {
            let norm = if term.match_kind == LexiconMatch::Regex {
                term.term.to_lowercase()
            } else {
                normalize_for_lexicon(&term.term)
            };
            if norm.is_empty() {
                continue;
            }

            if term.applies_to.iter().any(|s| s == "host") {
                for tok in norm.split_whitespace() {
                    if tok.len() >= 4 {
                        host_token_terms.insert(tok.to_string());
                    }
                }
            }

            if term.applies_to.iter().any(|s| s == "content") {
                let idx = content_terms.len();
                let stored = LexiconTerm {
                    term: norm.clone(),
                    ..term.clone()
                };
                if stored.match_kind == LexiconMatch::Regex {
                    if let Ok(re) = Regex::new(&format!("(?i){}", stored.term)) {
                        content_regexes.push((re, idx));
                    }
                } else {
                    ac_patterns.push(norm);
                    content_ac_indices.push(idx);
                }
                content_terms.push(stored);
            }
        }

        let content_ac = if ac_patterns.is_empty() {
            None
        } else {
            AhoCorasick::new(&ac_patterns).ok()
        };

        // Host/SAN patterns from PRD Appendix A.1
        let host_regexes = vec![
            Regex::new(r"^(slot|gacor|toto|togel|maxwin|mahjong|spaceman|judi|bola|casino|poker)[a-z]*\d{1,5}$").unwrap(),
            Regex::new(r"(link|situs|daftar|login|agen|bandar)-?(slot|togel|judi|bola|casino)").unwrap(),
            Regex::new(r"^(bet\d+|\d+bet)$").unwrap(),
        ];

        // Extra high-signal host tokens from Appendix A.1
        for extra in ["olympus", "bonanza", "sbobet", "maxwin", "spaceman", "mahjong", "gacor", "togel", "slot"] {
            host_token_terms.insert(extra.to_string());
        }

        Self {
            version,
            content_terms,
            content_ac,
            content_ac_indices,
            content_regexes,
            host_token_terms,
            host_regexes,
        }
    }

    pub fn from_yaml_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let (version, entries) = websentinel_core::config::parse_lexicon_yaml(path)?;
        let terms = entries
            .into_iter()
            .map(|e| LexiconTerm {
                term: e.term,
                match_kind: e.match_kind,
                tier: e.tier,
                category: e.category,
                applies_to: e.applies_to,
            })
            .collect();
        Ok(Self::build(version, terms))
    }

    /// Match normalized content text with token-boundary checks for `token` terms.
    pub fn match_content(&self, raw_text: &str) -> Vec<LexiconMatchHit> {
        let normalized = normalize_for_lexicon(raw_text);
        let padded = format!(" {normalized} ");
        let mut seen = HashSet::new();
        let mut hits = Vec::new();

        if let Some(ac) = &self.content_ac {
            for mat in ac.find_overlapping_iter(&padded) {
                let term_idx = self.content_ac_indices[mat.pattern().as_usize()];
                let term = &self.content_terms[term_idx];

                // Enforce word boundary on both token and phrase matches to avoid substring false positives
                let start = mat.start();
                let end = mat.end();
                let left_ok = padded.as_bytes().get(start.saturating_sub(1)) == Some(&b' ');
                let right_ok = padded.as_bytes().get(end) == Some(&b' ');
                if !left_ok || !right_ok {
                    continue;
                }

                if seen.insert((term.term.clone(), term.category)) {
                    hits.push(LexiconMatchHit {
                        term: term.term.clone(),
                        tier: term.tier,
                        category: term.category,
                    });
                }
            }
        }

        let lower_raw = raw_text.to_lowercase();
        for (re, term_idx) in &self.content_regexes {
            let term = &self.content_terms[*term_idx];
            if re.is_match(&lower_raw) && seen.insert((term.term.clone(), term.category)) {
                hits.push(LexiconMatchHit {
                    term: term.term.clone(),
                    tier: term.tier,
                    category: term.category,
                });
            }
        }

        hits
    }

    /// Match hostname or TLS SAN according to Appendix A.1 rules (prevents `alphabet.com` FP).
    pub fn match_host(&self, host: &str) -> Option<String> {
        let lower = host.trim().to_ascii_lowercase();
        let labels: Vec<&str> = lower.split('.').collect();
        // Exclude TLD label from token matching
        let check_labels = if labels.len() > 1 {
            &labels[..labels.len() - 1]
        } else {
            &labels[..]
        };

        for label in check_labels {
            if self.host_regexes.iter().any(|re| re.is_match(label)) {
                return Some(label.to_string());
            }
            for sub in label.split('-') {
                if self.host_regexes.iter().any(|re| re.is_match(sub)) {
                    return Some(sub.to_string());
                }
                if sub == "bet" && label.contains('-') {
                    return Some("bet".to_string());
                }
                let stripped = sub.trim_end_matches(|c: char| c.is_ascii_digit());
                if stripped.len() >= 4 && self.host_token_terms.contains(stripped) {
                    return Some(stripped.to_string());
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_engine() -> LexiconEngine {
        LexiconEngine::build(
            "test-v1".into(),
            vec![
                LexiconTerm {
                    term: "slot gacor".into(),
                    match_kind: LexiconMatch::Phrase,
                    tier: 1,
                    category: ThreatCategory::OnlineGambling,
                    applies_to: vec!["content".into(), "host".into()],
                },
                LexiconTerm {
                    term: "mahjong ways".into(),
                    match_kind: LexiconMatch::Phrase,
                    tier: 2,
                    category: ThreatCategory::OnlineGambling,
                    applies_to: vec!["content".into(), "host".into()],
                },
                LexiconTerm {
                    term: "bandar".into(),
                    match_kind: LexiconMatch::Token,
                    tier: 3,
                    category: ThreatCategory::OnlineGambling,
                    applies_to: vec!["content".into()],
                },
            ],
        )
    }

    #[test]
    fn matches_obfuscated_gambling_terms() {
        let eng = sample_engine();
        let hits = eng.match_content("Daftar 𝗦𝗟𝗢𝗧 g4cor hari ini! Main m4hjong ways di sini.");
        assert!(hits.iter().any(|h| h.term == "slot gacor" && h.tier == 1));
    }

    #[test]
    fn host_matcher_avoids_alphabet_false_positive() {
        let eng = sample_engine();
        assert!(eng.match_host("slot88.xyz").is_some());
        assert!(eng.match_host("jp-bet-gacor.online").is_some());
        assert!(eng.match_host("mahjong-ways.site").is_some());
        assert!(eng.match_host("alphabet.com").is_none());
        assert!(eng.match_host("bandarlampungkota.go.id").is_none());
    }
}
